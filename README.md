<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/bdhelper-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/logo/bdhelper-logo-light.svg">
    <img alt="BitDefender Helper tool" src="docs/logo/bdhelper-logo-light.svg" height="72">
  </picture>
</p>

# BDHelper: Bitdefender GravityZone MCP server, REST API and dashboard

**BDHelper (BitDefender Helper tool) is an unofficial MCP server, REST API and web dashboard for Bitdefender GravityZone that adds what an analyst team misses around the console: pull files from endpoints even when they are offline right now, retrieve quarantined samples, edit tags in bulk, and keep track of hosts and of what the console's users did, and let an AI assistant answer questions about incidents over the Model Context Protocol (MCP).**

The GravityZone web console can open a remote shell on an endpoint, pull a file off it or hand you a quarantined sample, but it does so for one person, in one browser session, on a host that is online at that moment. BitDefender Helper tool (`bdhelper`) signs in to the console as a service account (password and TOTP), automates the console's web interface, and puts that behind a documented REST API and a dashboard for analysts. "Keep the console open until that laptop comes back online" becomes a queued request that retries for up to 14 days and, with a mail relay configured, mails the requester when the file is ready. Incidents, hosts, quarantined files and custom detection rules can also be queried from a chat client through an optional MCP endpoint, as the signed-in person; optional, off-by-default tools let the chat client propose an incident note, a status or assignee change or a response action, which a person then approves on the dashboard.

Unofficial: not affiliated with or endorsed by Bitdefender. For defensive use on systems you are authorized to manage. Read the [disclaimer](#disclaimer-and-trademarks) before use.

Blog post with a walkthrough and screenshots: [BDHelper: a Bitdefender GravityZone MCP server, REST API and dashboard](https://cln.io/blog/bdhelper-bitdefender-gravityzone-mcp-server/).

## What BDHelper adds on top of GravityZone

Not a replacement for the console: these are the things that were missing for day-to-day SOC work (as of December 2026, as far as the author could find).

| You want to | With GravityZone alone | With BDHelper |
|---|---|---|
| Get a file from a laptop that is offline | Wait until it is online and try again yourself; a retrieved file is kept for 24 hours | A queued request that checks and retries for up to 14 days and mails you when the file is ready |
| Know when that host will be back | Last-seen time | A learned weekly pattern per host: *usually online Mon–Fri 08:00–18:00, next likely today 08:00 (82 %)* |
| Ask about incidents in a chat client | No MCP server from the vendor | An MCP server where every analyst signs in as themselves and every tool call is audited |
| Let an assistant act | – | Proposals only: an incident note, status change or response action changes nothing until a person approves it |
| Retag many hosts from a list | Per selection in the console | Paste a host list, per-host before → after preview, verified batches, CSV report, revert |
| See which custom rule fires how often | Per incident | Per rule: its incidents and hosts on one page, with counts |
| Start the day | Open the console | One morning mail with the last 24 h, sent exactly once |
| Prove who downloaded what | – | Every request, retrieval and download in an audit log under the person's name; downloads always in a password ZIP |
| Check the service itself | – | Status page, firewall check, verification report and a `doctor` CLI |

## Features

All hosts and users in the screenshots are invented. Configuration and details for each feature are further down.

### File requests that wait for the host

- Search the host, paste the path (quotes from Explorer's *Copy as path* are fine), add a reason, submit.
- The path is checked first: a missing file or an access-denied fails at once with a clear message instead of retrying for days.
- Host offline? The request waits and retries, every minute at first, then hourly, for up to 14 days.
- Live status per request: queued, waiting for host, retrieving, ready, failed, cancelled, expired, with attempts and the next retry.
- One mail when it is ready (or failed / expired), with the link. The file is never attached.
- Downloads are always a password-protected ZIP. Stored files have a quota (2 GiB by default) and a retention (31 days), then the content is dropped and the request stays.
- Uploads to an endpoint go through the same queue.
- People see their own requests, admins see all of them.

![File request waiting for a host](docs/screenshots/request-submitted-progress.png)

### Host inventory that knows when a host is usually online

- A local index of every endpoint, so search is instant: name, FQDN, IP or logged-in user.
- Filters and sorting on every column: online state, OS, last seen, group, user, tag, hosts with waiting requests.
- The whole view lives in the URL, so a filtered list can be shared as a link.
- Every sweep records who is online per weekday and hour. After a while a waiting request says *usually online Mon-Fri 08:00-18:00, next likely today 08:00 (82 %)*.
- A host page with everything known about it and a *Request file from this host* button.

![Host inventory with filters](docs/screenshots/hosts-filtered-sorted.png)

### Quarantine you can search

- The last 30 days of the console's quarantine kept locally, so filtering by host, path or threat is instant.
- Retrieve a sample from the list and download it, always inside a password ZIP.
- Every retrieval and download is in the audit log with the person's name.

![Quarantine list](docs/screenshots/quarantine-list.png)

### Bulk tag editor with a preview and a way back

- For admins. Pick hosts from a filtered list, or paste a host list.
- Choose tags to add and tags to remove. Automatic tags are shown but never touched.
- The preview is mandatory: totals per tag, skipped hosts with the reason, and every host's tags before and after.
- You confirm by typing the number of hosts.
- The first host is written alone and read back. Then verified batches that stop at the first mismatch.
- A CSV report at the end, and a revert that goes through the same preview.

![Bulk tag editor preview](docs/screenshots/tags-bulk-preview.png)

### Custom detection rules with their incidents

- All custom detection rules (basic criteria, YARA, advanced queries) in one searchable list.
- Per rule: open and total incidents in the window, and when it last fired. Good for finding the noisy rule and the one that never fires.
- A rule page shows the conditions, the automatic actions and the incidents it raised, linked to the host pages.

![Custom detection rule with its incidents](docs/screenshots/rule-detail-incidents.png)

### Console activity: who did what

- The console's own user-activity log, read back through its full history.
- An overview: logins, failed logins, logins from a new device, changes, most active users.
- Remote-shell sessions as their own list: who, when, on which host, how long, with the stored transcript.
- A Console tasks page: did that isolate or kill process actually run, what is still pending.

![Console activity overview](docs/screenshots/console-activity.png)

### Daily SOC digest

- One mail every morning with the last 24 hours: new incidents by severity and status, what changed against the day before, top hosts and detections, high-severity incidents still open.
- Sent exactly once per day, also with restarts or several replicas.
- If the console can't be read, you get a short "unavailable" mail instead of a digest with wrong zeros.
- Preview and *Send now* on the Status page. Weekends can be skipped.

### Status, health and an error log

- One Status page: console session, remote-shell readiness, queue, storage, background jobs, mail relay.
- A health dot in the navbar on every page, with the reasons in its tooltip.
- A firewall check that tests, without logging in, whether the container can reach everything it needs.
- A verification report to run after a deploy. It is paste-safe: no user names, host names or paths.
- An error log that groups repeated errors, keeps counts and versions, and exports to JSON or CSV after weeks of running.
- A test-mail button, so the relay can be checked before real mails go out.
- A `doctor` CLI in the image for when the web side is the thing that's broken.

![Status page](docs/screenshots/status-overview.png)

### Audit trail and sign-in

- No accounts of its own: sign-in and groups come from your reverse proxy (forward auth).
- Two groups: users see and manage their own requests, admins see everything and get the write features.
- Every request, download, tag change, approval and MCP tool call is written to the audit log under the person's name.

### REST API with docs

- Devices, incidents, quarantine, tasks, queues and the inventory over a documented REST API.
- OpenAPI 3 generated from the code, served offline in Scalar, Swagger UI and Redoc.


### MCP server for chat clients

- Analysts ask a chat client such as LibreChat (directly or through LiteLLM); each person signs in with their own account (OAuth) and every tool call is audited as that person.
- 26 tools, 20 always on and read-only: incidents (list, summary, first look, raw detail with the process tree), indicators, stored-event search and host timelines, hosts, tags, policies, quarantine, blocklist, console tasks, detection rules, risk management, console activity.
- Off by default, one switch each: Live Search (a read-only query on 1 to 5 named endpoints), proposals for incident notes, status and assignee, and proposals for response actions (kill a process, quarantine a file, blocklist a SHA-256, isolate a host, remove isolation; administrators only).
- A proposal changes nothing: a person approves it on the dashboard, on a page that shows exactly what will be sent. See [MCP (OAuth)](#mcp-oauth).

TypeScript on Node.js with Express, socket.io-client and SQLite. It ships as a Docker image (`clnio/bdhelper`) for Docker / Docker Swarm behind a reverse proxy with forward auth, which supplies sign-in, group membership and the identity recorded in the audit log.

## Disclaimer and trademarks

- **Unofficial.** BitDefender Helper tool is an independent project. It is not affiliated with, sponsored or endorsed by Bitdefender. Bitdefender and GravityZone are trademarks of their owner, used here only to say what this software works with.
- **Internal interfaces.** The service automates the GravityZone web console: it signs in like a browser and uses the console's internal, undocumented JSON-RPC and WebSocket interfaces, observed in the author's own browser traffic. Bitdefender can change them at any time, and any part of this project can stop working without notice.
- **Your agreement with Bitdefender.** Bitdefender's terms (for example its Master Service Agreement) restrict reverse engineering and use of the services outside their documentation. You are responsible for checking that running this software against your console is permitted under your own agreement with Bitdefender. This is not legal advice.
- **No warranty.** The software is provided as is, under the MIT licence, without warranty of any kind. It can act on endpoints (file retrieval, tag edits and, when enabled, response actions); test it on a non-production tenant and use it only on systems you are authorised to manage.

## Screenshots

| | |
|---|---|
| ![Requests dashboard](docs/screenshots/request-submitted-progress.png) | ![Hosts with filters](docs/screenshots/hosts-filtered-sorted.png) |
| File requests: pick a host, give a path, follow it to a password-protected download | Hosts: the hostname index with per-column filters, presence and tags |
| ![Bulk tag preview](docs/screenshots/tags-bulk-preview.png) | ![Quarantine](docs/screenshots/quarantine-list.png) |
| Bulk tag editor: per-host before → after preview, then a verified operation | Quarantine: search and retrieve quarantined files |
| ![Remote shell transcript](docs/screenshots/remote-shell-transcript.png) | ![Status](docs/screenshots/status-overview.png) |
| Console activity: the console's user log and remote-shell transcripts | Status: lanes, queue, storage, mail, firewall check and error log |

All screens (36, invented data): [docs/screenshots](docs/screenshots/README.md).

## Routes

Every route below exists and is documented in the OpenAPI spec: API docs at **`/api-docs`** (Scalar; Swagger UI and Redoc one click away), raw JSON at **`/api-docs.json`** (tests keep the table, the spec and the registered routes in sync; see [API docs](#api-docs)). `{id}` for devices is a hostname, an endpoint id or a protected entity id.

| Method | Path | What it does |
|---|---|---|
| GET | `/` | Redirect to `/dashboard/` |
| GET | `/api-docs.json` | The OpenAPI 3 spec as JSON (the one every viewer under `/api-docs` renders), `servers` set to the requesting host |
| GET | `/health` | Container probe: `{status, authenticated, uptime, build}` (`build` = version, git sha, build date, image tag), no console call |
| GET | `/api/health` | Service health (API, authentication, WebSocket mode) |
| GET | `/api/self-test` | `level=quick\|full`, `deviceId`, `downloadPath`, `uploadPath` |
| POST | `/api/auth` | Log in if there is no session (optional, routes log in on demand) |
| POST | `/api/authenticate` | Force a fresh login. Never returns session tokens |
| GET | `/api/auth/status` | Live session state `none\|pending2fa\|ok` (getUserInfo) |
| GET | `/api/devices` | Paginated device search (`search` = name prefix, `raw`) |
| GET | `/api/devices/resolve` | `hostname=` → ids. Exact match wins, unique prefix accepted, 409 for duplicate names |
| GET | `/api/devices/{id}` | Search row + `getProtectedEntityDetailsByEndpointId` + `getEntityInfo` |
| GET | `/api/devices/{id}/incidents` | Incidents with the console's `entities` filter for this host |
| POST | `/api/devices/{id}/exec` | `{command}` through the remote shell. Needs `ALLOW_EXEC=true` |
| POST | `/api/devices/{id}/upload` | `{file: base64, name}` to console remote-access storage (`?async=true` queues it) |
| POST | `/api/devices/{id}/download` | `{path}` → the file (ZIP) via `prepareDownloadingProcess`; `format=json` for base64, `?async=true` queues it |
| POST | `/api/devices/{id}/download/{filepath}` | Same, path in the URL |
| GET | `/api/networks` | Child groups + endpoints under `nodeId` (default: company root) |
| GET | `/api/sessions/{deviceId}/status` | Remote-session lock for a host (one session per host) |
| GET | `/api/incidents` | `status`, `type=xdr\|edr`, `assignee=me\|unassigned\|<id>`, `host`, `search`; `per_page` ≤ 100 |
| GET | `/api/incidents/{id}` | By backend `_id` or incident number |
| GET | `/api/incidents/{id}/alerts` | XDR alerts / EDR events (`eventType`) |
| GET | `/api/incidents/{id}/nodes` | XDR graph / EDR process tree |
| GET | `/api/incidents/{id}/risks` | XDR risk summary |
| GET | `/api/incidents/{id}/actions` | Response actions (XDR or EDR) |
| GET | `/api/risks/summary`, `/api/actions` | **410 Gone**: both RPCs need an incident id; use the per-incident routes |
| GET | `/api/quarantine` | Quarantine list (default last 30 days; `filePath`, `days`, dates, `dir`) |
| POST | `/api/quarantine/retrieve` | `{recordIds[], archiveName?, archivePassword?}` → 202 + `poll` |
| POST | `/api/quarantine/{recordId}/retrieve` | Same, one record |
| GET | `/api/quarantine/{recordId}` | Poll: `actionStatus` 0 → 5 → 7 (archive ready, `download` URL) |
| GET | `/api/quarantine/download/{fileId}` | `validateRetrievedFile`, then stream the password-protected ZIP |
| GET | `/api/quarantine/validate/{endpointId}` | `{endpointId, canRetrieve, reason?}` |
| GET | `/api/tasks` | Console tasks (default last 7 days) |
| GET | `/api/tasks/{taskId}` | One task by `_id`, with subtasks and `downloadInfo` for retrievals |
| GET | `/api/tasks/{taskId}/subtasks` | Subtasks |
| POST / GET | `/api/queue/files` | Submit / list file retrieval jobs (`status`, `deviceId`, `requestedBy`) |
| GET / DELETE | `/api/queue/files/{jobId}` | Job status (`?include=content` for base64) / cancel |
| POST | `/api/queue/files/{jobId}/retry` | Retry a failed, expired, cancelled or pending job |
| POST / GET | `/api/queue/uploads` | Submit / list upload jobs |
| GET / DELETE | `/api/queue/uploads/{jobId}` | Upload job status / cancel |
| POST | `/api/queue/uploads/{jobId}/retry` | Retry an upload job |
| GET | `/api/queue/stats` | Counts per status for both queues |
| GET | `/api/queue/storage` | Retrieved-content storage: used/quota, retention, evictions |
| POST | `/api/queue/maintenance/vacuum` | `VACUUM` queue.db to return space freed by evictions |
| GET | `/api/queue/hosts/{deviceId}/status` | Live online state of a host (resolver, `specifics.isOnline`) |
| GET | `/api/queue/remote-shell` | Remote-shell readiness: websocket connect + authenticate probe with the shared session (jobs are refused while it fails) |
| POST | `/api/queue/remote-shell/check` | Probe the remote shell now |
| GET | `/api/inventory/hosts` | Hostname index search: `q` (name, FQDN, IP, logged-in user), `online`, `os=windows\|linux\|mac\|other`, `state=online\|offline\|unknown`, `seen_within` / `not_seen_for` (`24h`, `7d`, …; agent last sync), `details=ok\|failed\|pending`, `group` (prefix), `user` (token prefix), `waiting=true` (hosts with waiting requests), `tag=<id>` (repeatable: hosts with ALL the given tags), `untagged=1`, `sort=name\|fqdn\|ip\|os\|group\|user\|online\|last_seen\|agent\|remote` + `dir=asc\|desc` (nulls last, ties by name), `facets=true` (state / OS counts under the other filters); no console call |
| GET | `/api/inventory/tags` | GravityZone tags (catalogue: custom and automatic) with host counts (total, online, by OS family), tag ids on hosts missing from the catalogue (`unknown`), hosts without tags, the company's tag limit; no console call |
| GET | `/api/inventory/tags/{id}` | One tag with its host counts and the tags that share its hosts (`cooccurring`); its hosts: `/api/inventory/hosts?tag={id}` |
| GET | `/api/inventory/hosts/{ref}` | One indexed host by name, FQDN, IP, endpoint id or protected entity id, with `raw` and `details` |
| GET | `/api/inventory/hosts/{id}/presence` | Host presence tracker: when the host is usually online (`typicalWindows`, `typicalLabel`, `uptimeByDow`) and `nextLikelyOnline` {at, confidence, basis: bucket / pooled / transition / none}; `id` = protected entity id or endpoint id |
| GET | `/api/inventory/status` | Index lanes, counts (total, online, by OS, details coverage), `stale` |
| POST | `/api/inventory/sync` | `{lane: endpoints\|details\|presence\|tags}`: run a lane now (admin) |
| GET | `/api/diagnose` | Staged checklist against the console (token, see [DIAGNOSE.md](DIAGNOSE.md)) |
| POST | `/api/diagnose/rpc` | Raw RPC, read-only allowlist (token) |
| POST | `/api/diagnose/ws` | Socket.IO shell handshake probe (token) |
| GET | `/api/diagnose/har-expectations` | Static HAR request/response shapes |
| GET | `/api/diagnose/connectivity` | Connectivity chain config → DNS → TCP → TLS → HTTP → login → device read → WebSocket with the running configuration; JSON or SSE `?stream=1` (token) |
| GET | `/api/diagnose/state` | "Why is nothing moving": findings from local state (session, workers, queue, inventory, storage, recent errors) (token) |
| GET | `/dashboard/api/me` | Current Authentik user, logout URL, admin flag, download archive password, theme |
| GET | `/dashboard/api/session` | Sign-in session probe of the dashboard pages: `{session: active, user}` whenever the request reaches the service (before the group gate and the database). Once the forward-auth session has ended the proxy answers it with its redirect / 401 / sign-in page instead, and the page shows *Your session has ended* (detection only, no auth of its own) |
| GET | `/dashboard/api/hosts` | Host search for the request form (`q`); each host with its compact `presence` |
| POST / GET | `/dashboard/api/requests` | Create a file request / list (own, `all=1` for admins, `status`, `q`); listed rows carry the host's compact `presence` |
| GET | `/dashboard/api/requests/{id}` | One request |
| GET | `/dashboard/api/requests/{id}/events` | Its audit events |
| POST | `/dashboard/api/requests/{id}/cancel` | Cancel |
| GET | `/dashboard/api/requests/{id}/download` | Download the retrieved file |
| DELETE | `/dashboard/api/requests/{id}/content` | Delete the retrieved content now (owner or admin) |
| GET | `/dashboard/api/audit` | Audit log (admins) |
| GET | `/dashboard/api/tags/write-status` | Bulk tag editor: writes enabled (TAGS_WRITE_ENABLED), admin flag, limits, the running operation (any dashboard user) |
| POST | `/dashboard/api/tags/operations/preview` | Bulk tag editor (admins): preview add / new / remove of custom tags on hosts (ids or a Hosts filter), per host before → after, signed 10-minute token |
| POST | `/dashboard/api/tags/host-list/validate` | Bulk tag editor (admins): resolve a pasted host list (`lines` or `text`) on the local host index only, per entry matched / not found / ambiguous / duplicate / not eligible / invalid, `hostIds` for the preview; counts audited, never names |
| GET | `/dashboard/api/tags/operations/preview/{token}/hosts` | Bulk tag editor (admins): every host of a preview, paged |
| POST | `/dashboard/api/tags/operations` | Bulk tag editor (admins): start an operation from a preview (`previewToken`, `confirmCount`); one at a time |
| GET | `/dashboard/api/tags/operations` | Bulk tag editor (admins): operations, newest first |
| GET | `/dashboard/api/tags/operations/{id}` | Bulk tag editor (admins): one operation (state, counts, stop reason) |
| GET | `/dashboard/api/tags/operations/{id}/hosts` | Bulk tag editor (admins): per-host results (`result`, paged) |
| GET | `/dashboard/api/tags/operations/{id}/report.csv` | Bulk tag editor (admins): per-host report as CSV |
| POST | `/dashboard/api/tags/operations/{id}/cancel` | Bulk tag editor (admins): cancel (between batches) |
| POST | `/dashboard/api/tags/operations/{id}/revert/preview` | Bulk tag editor (admins): preview the revert of a finished operation |
| PATCH | `/dashboard/api/tags/{tagId}` | Bulk tag editor (admins): rename a custom tag / edit its description |
| DELETE | `/dashboard/api/tags/{tagId}` | Bulk tag editor (admins): delete a custom tag no host carries |
| GET | `/dashboard/api/activity` | Console activity stored by the activity lane: what the console's users did (filters `from`, `to`, `q`, `user`, `ip`, `target`, `model`, `action`, `flag`; `sort`, `dir`, `page`, `per_page`), with facets |
| GET | `/dashboard/api/activity/facets` | Console activity: counts per area, action and user under the filters, and every area / action label |
| GET | `/dashboard/api/activity/overview` | Console activity summary of a period: events per day, most active users, logins, failed logins, new devices, remote-shell sessions, changes |
| GET | `/dashboard/api/activity/sessions` | Remote-shell sessions with the state of their session logs |
| GET | `/dashboard/api/activity/sessions/{streamId}` | One remote-shell session: facts, file lists, records |
| GET | `/dashboard/api/activity/sessions/{streamId}/transcript` | Its stored transcript as plain text, terminal escapes stripped (audited, rate-limited) |
| GET | `/dashboard/api/activity/sessions/{streamId}/download` | Its session log ZIP; not stored yet = one console try, else 409 at once (audited, 30 per user per 10 min) |
| GET | `/dashboard/api/activity/{id}` | One stored activity record with its raw details |
| GET | `/dashboard/api/activity/{id}/session-log` | The session log ZIP of the record's remote-shell session |
| GET | `/dashboard/api/rules` | Rules page: the stored custom detection rules (filters `q`, `enabled` on/off, `severity`, `kind` basic/yara/advanced, `hits=1`; `sort` name/severity/enabled/kind/open/total/hit/modified/created, `dir`, `page`, `per_page`) with open / total linked incidents of the window and the last hit, facets and the lane state |
| GET | `/dashboard/api/rules/{id}` | One rule: fields, criteria, EDR query / YARA / advanced query, automatic actions, and its linked incidents (`page`, `per_page`) with how each link was made |
| POST | `/dashboard/api/rules/refresh` | Ask the rules lane for a re-read now (202; no console call in the request) |
| GET | `/dashboard/api/quarantine` | Quarantine tab: the console's quarantine for a date window (`from`, `to`; default 30 days), filtered, sorted and paged here (`q`, `host`, `threat`, `status`, `sort`, `dir`, `page`, `per_page`); cached 60 s (`refresh=1`) |
| GET | `/dashboard/api/quarantine/{id}` | One quarantine record read fresh (`on` = its quarantine day) with its retrieval / download history |
| POST | `/dashboard/api/quarantine/{id}/retrieve` | Ask the console to retrieve the file into a password-protected archive (audited; 30 per user per 10 min) |
| GET | `/dashboard/api/quarantine/{id}/download` | Download that archive: always a password ZIP, `attachment` (audited with sha256) |
| GET | `/dashboard/api/mail` | Mail notification settings and last send result, no secrets (admins) |
| POST | `/dashboard/api/mail/test` | Send a test mail to your own address (admins) |
| GET | `/dashboard/api/digest` | Daily SOC digest settings and stored state: lane, next due time, today's and recent days' outcome, latest preview / send request (admins; digest.db only, no console request) |
| POST | `/dashboard/api/digest/run` | Ask the digest lane for a preview (`{"mode":"preview"}`) or to send the digest to `DIGEST_RECIPIENTS` now (`{"mode":"send"}`) (admins) |
| GET | `/dashboard/api/digest/requests/{id}` | One preview / send request: state, error, subject, plain text (admins) |
| GET | `/dashboard/api/digest/requests/{id}/preview.html` | The built digest's HTML, with its own policy for the Status card's sandboxed frame (admins) |
| GET | `/dashboard/api/status` | Status page data: server, console session, queue, per-request progress, `health` summary |
| GET | `/dashboard/api/health` | Health summary for the navbar dot: `{level: ok\|warning\|critical, reasons[], items[], checkedAt}` from local state and the cached session probe (no probe of its own) |
| GET / DELETE | `/dashboard/api/errors` | Error log (admins): one row per distinct error with count, first/last seen and versions (`since`, `until`, `source`, `severity` default `error,warn`, `state`, `min_count`, `q`, `sort`, `page`, `per_page`) / purge by `state` (required) and `before` |
| GET | `/dashboard/api/errors/export` | The whole error log as one document to collect after weeks (admins): `format=json` (default; build, version and time range, totals, every group with its samples), `ndjson` or `csv`; same filters, everything by default |
| GET / PATCH / DELETE | `/dashboard/api/errors/{id}` | One error group with its recent samples / `{state: open\|acknowledged\|resolved, note?}` (a resolved error reopens when it occurs again) / delete (admins) |
| POST | `/dashboard/api/client-errors` | Browser-side errors of the dashboard pages (any dashboard user; user from the SSO headers, 8 KB, 30 per 10 minutes per user and 200 for everyone, own small quota) |
| GET | `/dashboard/api/verify` | Verification report after a deploy (admins, Status page card *Verification report*; passive: no login, no console request, no lane start): build, data volume and databases, stored console login state, remote shell, inventory and presence-history move, quarantine and console-activity lanes, queue, storage, error log, mail, recent warn/error lines, settings; one `ok`/`warn`/`fail`/`pending`/`off` per check with a hint and an overall verdict; `format=text` for pasting. Holds no user names, addresses, host names or paths |
| GET | `/dashboard/api/mcp/usage` | MCP usage report (`days` = 1, 7 or 31; Status page card *MCP usage*, `/dashboard/status/mcp/usage`; read-only, from the audit table): calls per tool and over time, failure rate and top error codes per tool, p50 / p95 latency, never-used tools, the slowest and the recent failed calls with a truncated argument preview. Per-user counts and everyone's calls for `DASHBOARD_ADMIN_GROUP`, own calls only for other users. See [docs/mcp.md](docs/mcp.md) |
| GET | `/dashboard/api/actions` | Assistant actions (MCP write proposals; `MCP_WRITE_ACTIONS_ENABLED=true`, else 404): the viewer's own (owner = Authentik uid = the MCP token's `sub`), admins see everyone's; `status`, `page` |
| GET | `/dashboard/api/actions/{id}` | One proposal with the exact console request approving it would send; another user's answers the same 404 as an unknown id |
| POST | `/dashboard/api/actions/{id}/approve` `/dashboard/api/actions/{id}/reject` | Approve (sends the one console request now, atomically once, never retried: `done`, `failed` or `unknown`) or reject. Owner or admin, signed in; header `X-Bdhelper-Confirm: 1`, JSON body `{id}`, same origin; 409 when already decided or expired, 503 without a console session (stays pending) |
| GET | `/dashboard/api/tasks` | Console tasks (the console's Network > Tasks, read live: `Tasks.readRecords`, at most 5 pages of 100, never a login, cached 20 s, shared with `list_tasks`); `days` (1-31, default 7), `status` (`pending`, `in_progress`, `finished`), `type`, `owner` (text, applied over the rows read). Rows: name, owner (`bdhelper service account` for its own login), type (`type <n>` for codes not captured), status with progress, start (console time, no offset), `failed`, `matchedAction` (a bdhelper action approved on the dashboard whose task likely started within 2 minutes after it: matched by time). 503 without a console session, 502 when the answer is not a task list |
| GET | `/dashboard/api/tasks/{id}` | One console task's target hosts (`Tasks.readSubTasks`, as the console's "Subtasks of <task name>" view; cached 20 s): per host its name, console link, status with progress, start and the console's error text / code, plus the task's own row when it started in `days`. 400 for a malformed id, 503 / 502 as above |
| GET | `/dashboard/api/mcp/skills.md` `/dashboard/api/mcp/skills` `/dashboard/api/mcp/skills/download` | MCP briefing for chat clients (Status page card *MCP briefing*; every dashboard user; read-only, no console request): SKILLS.md as Markdown, as JSON with counts and the download formats, or `download?format=md|txt|skill-zip|skill|librechat-yaml` as an attachment. The MCP endpoint also serves it as the skill `skill://bdhelper-mcp/SKILL.md` (MCP Skills extension). See [docs/mcp-skills.md](docs/mcp-skills.md) |
| GET | `/dashboard/api/network` | Firewall check (admins, Status page; no login): DNS/TCP/TLS/HTTP reachability of the console, SSO login, websocket, Public API and proxy hosts from inside the container, verdict per destination (`reachable`, `blocked`, `refused`, `dns-failed`, `tls-error`, `unknown`) and a plain-text firewall request (`ticket`); 12 runs/min per IP |
| GET | `/dashboard/theme.css` | Theme stylesheet selected by `DASHBOARD_THEME` (`gravityzone` / `brick`) |
| GET | `/favicon.ico` | Site icon (ICO, 16 + 32 px) for clients that ask for it unprompted; the pages link `/dashboard/favicon.svg` with PNG fallbacks |
| GET | `/dashboard/requests/{id}` `/dashboard/status` `/dashboard/status/requests/{id}` `/dashboard/status/errors` `/dashboard/status/errors/{id}` `/dashboard/status/verify` `/dashboard/status/mcp` `/dashboard/status/mcp/usage` `/dashboard/status/digest` `/dashboard/audit` `/dashboard/hosts` `/dashboard/hosts/{ref}` `/dashboard/tags` `/dashboard/tags/operations` `/dashboard/tags/operations/{id}` `/dashboard/tags/host-list` `/dashboard/quarantine` `/dashboard/quarantine/{id}` `/dashboard/console-activity` `/dashboard/console-activity/sessions` `/dashboard/console-activity/sessions/{sid}` `/dashboard/console-activity/{id}` `/dashboard/rules` `/dashboard/rules/{id}` `/dashboard/actions` `/dashboard/actions/{id}` `/dashboard/tasks` `/dashboard/tasks/{id}` | The dashboard page for a view, so links and reloads open it (`/dashboard/requests/{id}` is the link in mails, `{ref}` = host id, hostname or FQDN); other unknown paths under `/dashboard` answer 404. Rows on the Status page (In progress, Recently finished) link to `/dashboard/requests/{id}`. Links of earlier builds (`/dashboard/#requests/{id}`, `#status`, `#hosts/…`, `#audit`, `/dashboard/status/requests/{id}`) are converted to these paths on load |

List routes return `{meta, filters, data}`; `meta` has `previous`, `next`, `current_page`, `previous_page`, `next_page` (URLs), `per_page`, `pages`, `count`. Errors return `{error, ..., timestamp}`: 400/404/409 for bad input, 502 when a GravityZone RPC fails (with `message`, `exceptionType`, `code`), 500 otherwise.

### API docs

The spec is generated from the `@swagger` JSDoc blocks next to each route (the files listed in `swaggerApis()`; shared schemas in `src/server/swagger-config.ts` and `src/server/swagger-jsdoc-helper.ts`), never written by hand:

- **At build time.** `npm run build` runs `tsc`, then `node dist/server/openapi-build.js`, which writes **`dist/openapi.json`** (`npm run build:openapi` repeats only that step). A YAML error in a doc block fails the build. The spec is stamped with the release version (see [Version](#version)) and the build provenance: `info.version` is `<version>+<short sha>` (e.g. `1.1.412+f0ebd60`) and `x-build` carries `version`, `gitSha`, `buildDate`, `imageTag`, `generatedAt` and `generatedBy`. The version comes from `BDHELPER_VERSION`, else the Docker build arg `VERSION`, else the checkout (`npm run version:print`; none in a shallow clone, then the `package.json` version); the sha from `BDHELPER_GIT_SHA`, else the Docker build arg `GIT_SHA`, else `git rev-parse HEAD`; date and tag from `BUILD_DATE` / `IMAGE_TAG` (the GitHub workflow passes all four to the builder stage).
- **Served.** The image ships only `dist/`, so the server reads `dist/openapi.json` for `/api-docs.json`. Running from the sources (`npm run dev`, tests, a checkout with `src/`) or without the file, it generates the spec from the JSDoc on the first docs request instead (`generatedBy: "runtime"`), so a stale build never hides a changed route.
- **Viewers.** The same spec in three styles, each at its own URL with a *Viewer* switcher under the dashboard navbar (the navbar's *API docs* link opens the default):

  | URL | Viewer | Package (devDependency, exact) | Try requests |
  |---|---|---|---|
  | `/api-docs/scalar` (`/api-docs` redirects here) | Scalar API reference | `@scalar/api-reference` 1.74.0 | Test Request panel, straight to this host |
  | `/api-docs/swagger` | Swagger UI | `swagger-ui-dist` 5.33.3 | Try it out, straight to this host |
  | `/api-docs/redoc` | Redoc | `redoc` 2.5.4 | read-only |

  Every asset is served by the service (no CDN, works without internet): `npm run build` copies the three bundles, their licences and the page script/styles (`src/server/api-docs-public/`) to `dist/api-docs/assets/` (`src/server/api-docs-build.ts`), served at `/api-docs/assets/<file>`; from a checkout they are read from `node_modules` / `src`. The pages carry no inline script (`docs.js` reads the viewer and spec URL from data attributes) and switch off the viewers' hosted features: Scalar's request proxy, developer toolbar / sharing, assistant, MCP, telemetry, remote fonts and *Generate SDK*; Swagger UI's online validator and query-string config; Redoc's CDN logo (patched out of the bundle at copy time). Each page has its own CSP (`docsCsp()` in `src/server/api-docs.ts`): everything `'self'`, `script-src 'self'` only, plus inline styles for Scalar and Redoc (they inject `<style>` at runtime), `worker-src blob:` for Redoc's search and `frame-src blob:` for Scalar's sandboxed HTML response preview. Unknown viewer names redirect to Scalar.
- **Checked.** `tests/server/swagger.test.ts` fails when a registered Express route (other than the docs viewer pages under `/api-docs`) has no spec entry or the spec documents a route that is not registered (and the same for the table above); `tests/server/openapi-build.test.ts` checks the generated file (key paths, provenance, every operation tagged with responses, every `$ref` resolvable); `tests/server/api-docs.test.ts` checks the three pages (CSP per page, same-origin assets only, hosted features off). Besides the docs pages, the only exemption is `UNPUBLISHED_ROUTE_PREFIXES` in `src/server/swagger-config.ts`: operator-only routes that are registered but deliberately left out of the spec and this table; the test fails if one of them shows up in the spec.

### How things work

- **Session.** The client owns one session with a single-flight login: RSA-encrypted credentials like the console, 2FA only when the console asks for it, TOTP from `BITDEFENDER_MFA_SEED`. An expired session is detected per request, logged in again once and the request retried.
- **Hostname index.** Device resolution asks the local inventory first and calls the console only when the index has no unambiguous answer (see [Hostname index](#hostname-index)).
- **Devices.** One name-filtered `ProtectedEntitiesEPS.readRecordsNirvana` (CEPS) returns both ids, `isOnline`, FQDN and OS. State-changing routes (exec, upload, download, queues) accept only an exact name/FQDN or a real id, never a prefix match.
- **Remote shell.** Socket.IO emits with acks for `authenticate` and `stream-start`; every incoming `stream-message` is acked. One session per host, shared by API calls and queue workers.
- **Incidents.** Detail routes choose the RPCs from the incident type (1 = XDR, 2 = EDR); pass `?type=xdr|edr` to skip the lookup. Responses carry both the backend `_id` and the analyst-facing `number`.
- **Quarantine.** All calls go to `CloudEndpoints`. Retrieve validates each endpoint (`validateRetrieveAction`, denied → 403); the console returns no task id, so you poll the record. A missing `archivePassword` is generated and returned. Records and tasks have no get-by-id RPC: single-item routes page through the date window (`?days=` narrows it).
- **Queues.** One SQLite table (`QUEUE_DB_PATH`) for retrievals and uploads. The device is resolved at submit; each attempt checks `isOnline` and retries after 1m, 2m, 5m, 15m, 30m, then hourly, until `expiresInDays` (default 14, `QUEUE_EXPIRES_IN_DAYS`) has passed. An attempt that finds the host offline counts as an attempt, so the default `maxAttempts` is every attempt that fits into the window (341 in 14 days) and only the window ends a waiting job; a smaller `maxAttempts` is honoured, a larger one clamped. Re-queueing (`POST …/{jobId}/retry`) resets the attempts and, if the window already passed, gives the job its window again from now. Jobs still waiting under the old defaults (7 days, 100 attempts) are extended once at startup to the current window counted from their creation. Statuses: `pending`, `processing`, `completed`, `stored_in_console`, `failed`, `expired`, `cancelled`. Lists never include file contents. `webhookUrl` must be public http(s) unless `WEBHOOK_ALLOW_PRIVATE=true`; it fires once when the job ends.

### Not verified against the console

These parts follow the code's best reading of the HARs but no capture confirms them:

- **Transfer frames read from the console client, not yet from a live HAR.** `remoteAccessUploadFinished` / `remoteAccessDownloadFinished` and the `rpc-json` validators come from the console's v15670 JavaScript. The job log prints every frame, ack shape and which stream id the finished frame carries; a success frame whose id sits outside `files[0].id` is accepted by a tolerant fallback and logged with a warning. `DOWNLOAD_VIA_SHELL=true` is a text-only fallback.
- **Incident status 3/4.** `1 = open` and `2 = investigating` are verified. Whether 3 means closed and 4 false positive (or the reverse) is not: override with `INCIDENT_STATUS_MAP` without a rebuild.
- **Host console link: the id.** The route `{base}/#!/network/endpoint/{24-hex id}` is verified live (2026-12-09, the address bar after opening an endpoint from Network); that the id is the inventory's `protectedEntityId` is inferred from the console's JavaScript (`navigateToNetworkAndShowDetailsPanel` with the grid row's `_id`), not compared on screen: open a host from Network and compare the address bar with the host's `consoleUrl`; override with `CONSOLE_HOST_URL` without a rebuild.
- **Blocklist check.** `check_blocklist` sends `BlockedFiles.readRecords {page, limit, sort, dir, filter}` as the console's API description and Blocklist page script define it; the request and the record shape (`specifics` per rule type) were never captured on the wire. Verify with the network tab on Incidents > Blocklist.
- **Risk management.** `list_risks` sends the grids' `readRecords` requests as seen live (2026-12-10). Verified live: the one-resource `endpointId` filter (risk of one host, `host`), the Findings and Account risks `indicatorId` name filters, the Account risks row shape, and the account-name lookup for an account risk. Not verified: the Vulnerabilities row shape (read defensively), several ids in one filter, most enum codes (shown as `code N`), which id kind a finding's `affectedDevices.ids` holds, and any text filter.
- **Policies.** `get_policy` sends `PolicyTemplates.getPolicy` and the Policies list's `readRecords` as seen live (2026-12-10). Not verified: most module flags against the console's labels (six were compared), list limits above 20 and other filters, the exclusions, every policy setting beyond the module flags.
- **Console tasks.** `list_tasks` and the Console tasks page send `Tasks.readRecords` and, for one task, `Tasks.readSubTasks` as seen live (2026-12-10; the endpoint path `CloudEndpoints/model` comes from the research HARs). Verified: both requests, the row and subtask shapes, status 0 / 1 / 3 and type codes 1281 (Isolate endpoint) and 1283 (Remove from isolation). Not verified: the other type codes (shown as `type <n>`), status 2, whether the warning icon is `hasFailedTasks`, what a failed subtask's `errorMessage` / `errorCode` look like (none was seen filled), the console's zone for `startDate` (the window is widened by a day each side), the grid's filters. `matchedAction` is a match by type and time only.
- **Indicator search fields other than IP.** `find_incidents_by_indicator`'s IP search is verified live (2026-12-09: the grid's Parameter search sends `searchFields.values.ip` with a plain string value, no alert-name filter beside it, `insertDemoIncident: true`, and returns the matching incident). MD5, SHA256, node name, username, file / process name and path and URL are sent the same way (only the property differs) but not confirmed live; a hit on one of them is checked against the same request without the field, and an ignored field is reported, its rows not counted.
- **Incident notes, endpoint incidents.** `XdrNotes.readNotes {incidentId}` is verified live (2026-12-09: a plain list, `[]` for an incident without notes); `EdrNotes.readNotes` was not observed and is inferred from the same console code path.
- **Quarantine total.** The list RPC does not always return a total; `meta.count_exact: false` marks an estimated count.
- **Quarantine tab.** The retrieve → poll → download flow is in the HAR captures (`readRecords`, `validateRetrieveAction`, `retrieveQuarantineFile`, `validateRetrievedFile`, `GET /storage/quarantine/<id>`), but the downloaded bytes are not, and the dashboard tab has not run against the live console yet. Unconfirmed: that the console accepts `infected` as archive password (the captures used an 11-character one; if it refuses, set `QUARANTINE_ARCHIVE_PASSWORD`); that the archive is a ZIP with every entry encrypted (if not, the tab wraps it in its own password ZIP and logs `not a fully encrypted ZIP`); that a retrieval for an offline endpoint stays at actionStatus 5/6 until the endpoint is back; filters other than the quarantine date (none are used).
- **Rules page, incident links.** The rule list's shape (`DetectionRules.readRecords`) and the per-rule incident filter (`searchFields.values.userDetectionRulesIds` with an array of rule ids: a rule that fired returns its incidents, one that did not returns none) are confirmed live. The alert-side links are not: `userDetectionRuleId` / `userDetectionDetails` / `userDetectionRules` on alerts come from the console's scripts and have not been seen filled on a live console (the incident records the filter returns carry no `userDetection*` field, so the filter is the link); the alert-name fallback assumes the alert carries the rule's name (seen in the console UI). `RULES_SOURCE=public-api` follows the published API reference only.
- **Upload to endpoint.** `POST /api/queue/uploads` with `destinationPath` pushes the file (metadata field, see Upload flow); the synchronous `POST /api/devices/{id}/upload` still stores in console storage only (`stored_in_console`).

## Quick start

```bash
docker run -d -p 3000:3000 \
  -e BITDEFENDER_BASE_URL=https://your-console.example.com \
  -e BITDEFENDER_USERNAME=your-username \
  -e BITDEFENDER_PASSWORD=$(echo -n 'your-password' | base64) \
  -e BITDEFENDER_MFA_SEED=your-totp-seed \
  clnio/bdhelper:latest
```

Local development: `npm install`, `cp .env.example .env`, edit it, `npm run dev`. Tests: `npm test`. Build: `npm run build`.

Before a push: `npm run verify && git push …` (`tsc --noEmit && jest`: type check and the whole suite). Never pipe the test run (`jest | tail` reports the exit code of `tail`, so a failing suite would still push), and never re-run a failure away: a test that fails only sometimes is a bug in the test or in the code, fix it.

### Version

Every image build carries a release version **`<major>.<minor>.<commit count>`**, e.g. `1.1.412`: one higher with every commit on main. It is computed at build time and nothing is committed back to the repository.

- **How it is formed.** `<major>.<minor>` come from the `version` in `package.json` (its patch number is ignored); `<commit count>` is `git rev-list --count HEAD` of the built commit. The logic is in `src/server/version.ts`; `npm run -s version:print` prints the same number from any full checkout, and the GitHub workflow runs exactly that (checkout with `fetch-depth: 0`) and passes it as the `VERSION` build arg, baked into the image as `BDHELPER_VERSION`.
- **Shallow clones** know only part of the history and would give a wrong (too small) count: the script refuses one (exit 1, message on stderr; `git fetch --unshallow` fixes it), and so the workflow fails instead of tagging a wrong number.
- **Raising major/minor.** Edit `package.json` by hand (`"version": "1.2.0"` or `"2.0.0"`) and commit; the next build is `1.2.<count>`. The count keeps running, it does not restart. The commit count belongs to this repository's history: images built before it was published carry `1.0.x` tags, so the minor was raised to 1 to keep tags increasing.
- **Image tags.** Each build of main is pushed as `clnio/bdhelper:main-<sha7>`, `:main`, `:latest` and **`:v<version>`** (e.g. `:v1.1.412`), all one digest; the image label `org.opencontainers.image.version` holds the version too.
- **Where it shows.** The startup line (`bdhelper 1.1.412 (git f0ebd60, built ..., image main) on Node ...`), `GET /health` (`build.version`), `GET /api/health` (`version`), the navbar badge (`v1.1.412 · f0ebd60`, image tag and build date in its tooltip), the Status page, the verification report's `build` check, the error log's versions (`1.1.412+f0ebd60`) and the API docs (`info.version`).
- **Local runs.** Without `BDHELPER_VERSION` (or with a malformed one) the version is the `package.json` version, with **`-dev`** appended when no git sha is baked either (`1.1.0-dev`): a local or harness run can never be mistaken for a released build.

## Configuration

Same variables as [.env.example](.env.example).

| Variable | Default | Purpose |
|---|---|---|
| `BITDEFENDER_BASE_URL` | *(required)* | Console URL, no trailing slash |
| `BITDEFENDER_USERNAME` | *(required)* | Console user |
| `BITDEFENDER_PASSWORD` | *(required)* | Password, base64 encoded |
| `BITDEFENDER_MFA_SEED` | *(required)* | Base32 TOTP seed |
| `BITDEFENDER_WS_URL` | discovered | Socket.IO URL for the remote shell |
| `BITDEFENDER_PLAINTEXT_LOGIN` | `false` | `true` = plaintext credentials only; default tries RSA-encrypted first, then falls back to plaintext when the console answers empty |
| `BITDEFENDER_TLS_INSECURE` | `false` | Accept invalid TLS certificates (last resort); also applies to the Public API (alias `ENRICHER_BITDEFENDER_INSECURE_TLS`) |
| `CONSOLE_INCIDENT_URL` | `{base}/#!/incidents/{id}` | Template of the GravityZone incident links (`consoleUrl` in MCP results, "Open in GravityZone" on the Rules page): `{base}` = origin of `BITDEFENDER_BASE_URL`, `{id}` = the incident's 24-hex id. Must give an absolute http(s) URL with `{id}`, else no links and a `[CONFIG]` line at startup |
| `CONSOLE_HOST_URL` | `{base}/#!/network/endpoint/{id}` | Template of the GravityZone host links (`consoleUrl` of hosts in MCP results, `hostConsoleUrl` on quarantine rows, "Open in GravityZone" in the Hosts page panel): `{id}` = the host's 24-hex protectedEntityId (never the endpoint id). Cloud console route taken from the console's code, not yet checked on a live address bar; on-premises: `{base}/#!/network/eps/endpoint/{id}`. Same checks and `[CONFIG]` line as `CONSOLE_INCIDENT_URL` |
| `BITDEFENDER_API_URL` | `BITDEFENDER_BASE_URL` | GravityZone Public API origin (`https://cloudgz.gravityzone.bitdefender.com` or the on-prem console; a trailing `/api` is accepted). Alias: `ENRICHER_BITDEFENDER_URL` (the name another tool uses for the same value) |
| `BITDEFENDER_API_KEY` | *(unset)* | Public API key (Network + General APIs). Set = the hostname index uses the Public API (see [Hostname index sources](#hostname-index-sources)). Alias: `ENRICHER_BITDEFENDER_API_KEY`; a value that is a path under `/run/secrets` is read from that file |
| `BITDEFENDER_API_TIMEOUT_MS` | `30000` | Per-request timeout of the Public API |
| `PORT` | `3000` | Listen port |
| `JSON_BODY_LIMIT` | `2mb` | Body limit for every route except the dashboard (16 KB) and uploads |
| `UPLOAD_BODY_LIMIT` | `50mb` | Body limit for `POST /api/devices/{id}/upload` and `POST /api/queue/uploads` |
| `LOG_LEVEL` | `info` | `none\|error\|info\|debug\|trace`. `info`: summary lines only (login steps, session events, inventory lane summaries, errors). `debug`: also one `[EDR-HTTP] request` / `response` line per console RPC (what `info` printed before). `error`: errors only |
| `LOGIN_LOG` | `verbose` | Console login log, printed at `LOG_LEVEL=info`: one `[AUTH] step i/n` line per login RPC (host, HTTP status, bytes, ms, result shape, cookie names with 8-hex fingerprints, Set-Cookie attributes, headers of interest), the `authenticate` payload shape (lengths and flags, never values), redacted bodies of failed answers and a summary box; the remote-shell probe prints its frames on every state change. `quiet` = the old one-liners |
| `JOB_LOG` | `verbose` | Per-job console story at `LOG_LEVEL=info`, everything the dashboard shows: `[JOB <id8> <host>]` attempt header (kind, path, requester, attempt n/max, age, expiry), one line per step with duration and outcome (resolve device + online, socket connect, authenticate ack, stream-start ack with "TOTP sent yes" (never the code), startup prompt + shell flavour, the `rpc-json` validateDownloadPath ack (or the `Test-Path` fallback as typed), `prepareDownloadingProcess` params, every websocket event received while waiting for `remoteAccessUploadFinished` (event name, keys, `payload.type`, size, ids as `<id len fp>`), the storage GET, HTTP status, Content-Disposition name, progress, bytes, sha256, archive type by magic bytes), a boxed verdict per failed attempt (error as the dashboard shows it, retry / permanent / expired, attempts left, meaning) and a ✅ line on success; dashboard events (`[REQUEST <id8> <host>]` created, status changes, cancel, download by whom, content deleted, mail sent/failed) one line each. Never cookies, csrf tokens, TOTP codes, credentials or file content. `quiet` = the old one-liners |
| `JOB_LOG_PATHS` | `full` | Remote paths in the job log: `full` = as sent (quoted); `hash` = length + sha256 prefix only (also for the precheck command) |
| `LOGIN_MAX_CONSECUTIVE_REJECTS` | `3` | Consecutive rejected logins, counted across restarts in `login-rejects.json` next to `QUEUE_DB_PATH` (reset by a successful login), after which the BOOT login is skipped so a restart loop cannot lock the account. An operator retry always sends one login; deleting the file also overrides. `0` = off |
| `CONSOLE_SESSION_PERSIST` | `true` | Keep the console session (PHPSESSID and the other session cookies, csrfToken, login time, session timeout) and the `deviceId` cookie the console issued after 2FA in `console-session.json` next to `QUEUE_DB_PATH` (mode 0600, atomic writes). On boot one `getUserInfo` with the stored session decides: the user answers → the session is resumed, no login is sent; anything else → the stored session is discarded and the normal login runs, carrying the stored `deviceId` so the console sees a known device instead of a new one. A resume check is never a login attempt (the restart guard does not count it). A stored session is tried only within the session timeout the console reported, capped at 24 h, since it was last saved; the file is ignored for another console URL or account (stored as hashes). The file holds live console credentials: whoever can read the data volume can act as the service account until the session ends. `false` = memory only (the file is removed), every restart logs in anew |
| `CONSOLE_DEVICE_ID_MAX_AGE_DAYS` | `365` | A stored `deviceId` issued longer ago than this is not sent (the next login gets a new one); `0` = only the cookie's own expiry (5 years). A login that fails while carrying the stored id drops it |
| `LOG_REQUESTS` | `false` | Log every HTTP request and response line (noisy; the dashboard polls every few seconds) |
| `RPC_TIMEOUT_MS` | `15000` | Per-request timeout for console RPCs (a host that accepts the connection but never answers fails fast) |
| `REMOTE_SHELL_GATE` | `true` | Refuse new file/upload jobs (503 `remote_shell_unavailable`) and pause the workers while the remote-shell websocket rejects the session; `false` only reports it |
| `REMOTE_SHELL_RECHECK_MIN` | `10` | Minutes between remote-shell readiness probes (also probed after every login) |
| `ALLOW_EXEC` | `false` | Allow command execution |
| `DOWNLOAD_VIA_SHELL` | `false` | Legacy text-only download by typing into the shell |
| `DOWNLOAD_MAX_BYTES` | `536870912` | Cap for buffering a downloaded archive |
| `DOWNLOAD_PRECHECK_PATH` | `true` | Path check before a download: the console's `gzConsoleRemoteShell/validateDownloadPath` (rpc-json), the read-only `Test-Path` / `test -e` through the shell only when that RPC is unavailable; a missing path fails the job at once |
| `DOWNLOAD_PERMANENT_AFTER_TIMEOUTS` | `3` | Fail a retrieval after this many consecutive "download-ready not received" timeouts while the host was online |
| `QUARANTINE_ARCHIVE_PASSWORD` | `DOWNLOAD_ARCHIVE_PASSWORD`, else `infected` | Password the console is asked to put on archives retrieved from the Quarantine tab (shown to the analyst). Set it when the console refuses the default |
| `QUARANTINE_CACHE_MS` / `QUARANTINE_MAX_PAGES` | `60000` / `20` | Quarantine tab: how long a date window outside the stored list is kept; console pages of 100 records the background lane reads per run (a longer read goes on at the next 15 s tick until the whole window is stored; before 2026-11 this was a hard cap of the list), also the page cap of an on-demand read of a window outside the stored list |
| `QUARANTINE_FULL_PASS_SEC` | `21600` | Quarantine tab: seconds between full re-reads of the last 30 days, spread over ticks like the first pass; records the console no longer lists (deleted / restored there) are dropped. At least 600; `0` = never after the first pass |
| `QUARANTINE_MAX_RECORDS` | `50000` | Quarantine tab: safety bound of the stored list (at least 100). Beyond it only the newest are kept; the lane logs `[quarantine] safety bound reached`, the tab and the Status card say so (`window.truncated`) |
| `ACTIVITY_SYNC_INTERVAL_SEC` | `300` | Console activity: seconds between background reads of the console's user-activity log (Accounts > User Activity) into `ACTIVITY_DB_PATH` (at least 30). The lane never logs in itself: without a console session it waits. `0` = off (no `/dashboard/api/activity`) |
| `ACTIVITY_BACKFILL_DAYS` | `30` | Console activity: days read back on the first run (in one-day windows, at most 20 pages of 100 per run, the rest on the next 15 s ticks) |
| `ACTIVITY_RETENTION_DAYS` | `0` | Console activity: days the stored records, sessions and session logs are kept. **Changed default:** `0` = kept forever (builds up to 8ab36a6 defaulted to `365`; a deployment that never set it keeps everything from now on, and loses nothing it held). A positive value still prunes, and the full-history read does not fetch anything older than that horizon. Invalid or negative values mean forever; the store never prunes with a cutoff less than a day in the past |
| `ACTIVITY_FULL_HISTORY` | `true` | Console activity: once the regular backfill is done, read the console's whole user-activity history once, backwards from the oldest stored day (10 console calls per run, a run a minute while it lasts; new records first; windows sized from the console's count for the previous one, about 300 records, kept across runs). Progress is kept in `ACTIVITY_DB_PATH`. `false` = only `ACTIVITY_BACKFILL_DAYS` |
| `ACTIVITY_HISTORY_FLOOR` / `ACTIVITY_HISTORY_EMPTY_DAYS` | (none) / `730` | Console activity, full history: never read older than this console day (YYYY-MM-DD); and when the console's first record cannot be found, stop after this many days without any record |
| `ACTIVITY_SESSION_LOGS` | `true` | Console activity: fetch the session log (terminal transcript ZIP) of every ended remote-shell session in the background (at most 10 sessions per run; retried with backoff while the console has none, given up 48 h after the session ended). `false` = only on an explicit download |
| `RULES_SYNC_INTERVAL_SEC` | `900` | Rules page: seconds between background reads of the custom detection rules and of the incident links into `RULES_DB_PATH` (60..86400). The lane never logs in itself: without a console session it waits. `0` = off (no Rules API, no MCP rule tools) |
| `RULES_SOURCE` | `console` | Rules page: where the rule list comes from. `console` = `DetectionRules.readRecords` through the console session; `public-api` = `getCustomRulesList` of the Public API (needs `BITDEFENDER_API_KEY` with the **Incidents** API enabled on the key; without it the Status card and the page say so, one `[rules]` log line, no error-log entries) |
| `RULES_INCIDENT_WINDOW_DAYS` | `30` | Rules page: incidents (by last update) scanned for rule links and counted per rule (1..365) |
| `RULES_INCIDENT_MAX_PAGES` | `5` | Rules page: EDR incident pages of 100 read per run, newest first (1..50); a window holding more is marked partial |
| `RULES_ALERT_READS_PER_RUN` | `50` | Rules page: incidents whose alerts are read per run to find the rule they came from (0..1000; a backlog continues every minute). `0` = no alert-based links |
| `RULES_INCIDENT_RULE_FILTER` | `searchFields.values.userDetectionRulesIds` | Rules page: the request property of the console's per-rule incident filter (the Incidents grid's *Detection Rule ID*, captured live). Every rule's incidents are read with `{property: <this>, value: [<rule id>]}` (every status and type; the request is logged once) and linked as `rule_id_filter`. `off` or an empty value turns it off: new links then come from the alerts only, and filter links already stored stay until their incidents leave the window. Letters, digits, `.` and `_` |
| `QUARANTINE_SYNC_INTERVAL_SEC` | `300` | Quarantine tab: the lane keeps the whole last 30 days in `QUARANTINE_DB_PATH`; seconds between its regular runs (newest records, then the days of records whose status can still change; at least 30); the tab opens on that stored list at once. `0` = off: the tab reads the console on demand |
| `DOWNLOAD_ARCHIVE_PASSWORD` | `infected` | Password of the ZIP the dashboard wraps every download in (ZipCrypto, opens with unzip / 7-Zip / Explorer) and the default quarantine archive password; empty = serve the console archive as stored (quarantine then generates one) |
| `REMOTE_ARCHIVE_PASSWORD` | *(empty)* | Console-side password for the remote-shell archive (`prepareDownloadingProcess.password`). The console requires 12+ characters with upper case, lower case, a digit and a special character; an invalid value is ignored with a warning and the archive is requested without a password |
| `SHELL_PROMPT_REGEX` | built in | Prompt detection for custom shells |
| `SHELL_CONNECT_TIMEOUT_MS` | `10000` | Socket.IO connect timeout |
| `SHELL_AUTH_TIMEOUT_MS` | `10000` | `authenticate` ack timeout |
| `SHELL_STREAM_START_TIMEOUT_MS` | `15000` | `stream-start` ack timeout |
| `SHELL_STARTUP_TIMEOUT_MS` | `20000` | Wait for the first prompt |
| `SHELL_COMMAND_TIMEOUT_MS` | `120000` | Hard cap per command |
| `SHELL_IDLE_TIMEOUT_MS` | `15000` | Stop collecting after this long without output |
| `SHELL_PROMPT_SETTLE_MS` | `150` | Prompt must stay last this long |
| `SHELL_KEYSTROKE_DELAY_MS` | `20` | Pause after each acked keystroke |
| `SHELL_MAX_OUTPUT_BYTES` | `16777216` | Output cap per command |
| `SHELL_DOWNLOAD_TIMEOUT_MS` | `900000` | Wait for `remoteAccessUploadFinished` (the endpoint packing and uploading a download) or `remoteAccessDownloadFinished` (an upload pushed to the endpoint); the session lock of an attempt is this + 5 min |
| `SHELL_RPC_TIMEOUT_MS` | `15000` | Ack timeout of the remote-shell `rpc-json` requests (`validateDownloadPath`, `validateUploadPath`) |
| `SHELL_COLS` / `SHELL_ROWS` | `112` / `39` | Terminal size (as in the HAR) |
| `INCIDENT_STATUS_MAP` | `{"closed":4,"false_positive":3}` | Status name → number override |
| `INCIDENT_SCAN_MAX_PAGES` | `20` | Pages of 100 scanned by `GET /api/incidents/{_id}` |
| `DATA_DIR` | `.` (image: `/app/data`) | Directory of every database (queue, dashboard, quarantine, inventory, presence, errors) and `login-rejects.json`; mount the data volume here. Each `*_DB_PATH` below is an optional override of one file. Startup logs `[data] databases (DATA_DIR=...)` with every resolved path, and warns when `DATA_DIR` is missing or read-only or (production) a database lies outside it |
| `QUEUE_DB_PATH` | `DATA_DIR/queue.db` | Job queue SQLite file (also holds the retrieved file content; `login-rejects.json` sits next to it) |
| `QUEUE_EXPIRES_IN_DAYS` | `14` | Retry window of a retrieval or upload without `expiresInDays`: it keeps trying (offline checks included) until then; the default attempt budget is derived from it. Not the content retention (`STORAGE_RETENTION_DAYS`), which counts from completion |
| `STORAGE_QUOTA_BYTES` | `2147483648` (2 GiB) | Max retrieved content kept in queue.db; oldest evicted first; `0` disables retrieval |
| `STORAGE_RETENTION_DAYS` | `31` | Retrieved content older than this is evicted; `0` = no age limit |
| `STORAGE_SWEEP_INTERVAL_MS` | `600000` | Retention/quota sweep interval |
| `WEBHOOK_ALLOW_PRIVATE` | `false` | Allow private/loopback webhook targets |
| `WEBHOOK_MAX_CONTENT_BYTES` | `10485760` | Larger retrieved files are not inlined in the webhook |
| `ALLOW_DIAGNOSE` | `false` | Enable `/api/diagnose` |
| `DIAGNOSE_TOKEN` | *(unset)* | `X-Diagnose-Token` for every diagnose route except `har-expectations` |
| `DIAGNOSE_ALLOW_WRITE_RPC` | `false` | Allow RPCs outside the read-only allowlist |
| `INVENTORY_SOURCE` | `auto` | `auto` (Public API when `BITDEFENDER_API_KEY` is set, else the console), `public-api` or `console` |
| `INVENTORY_ENABLED` | `true` | `false` = no background sync (the index keeps serving what it has) |
| `INVENTORY_DB_PATH` | `DATA_DIR/inventory.db` | Hostname index SQLite file |
| `INVENTORY_REFRESH_MIN` | `60` | Full sweep of the endpoint list every N minutes (max 10080). The sweep is also the presence tracker's weekday-hour sample of every host: hourly fills every hour of the week, so "usually online" patterns can form; a longer interval (e.g. `360`) cuts console traffic but samples only a few hours of each day |
| `INVENTORY_DETAILS_PER_SYNC` | `50` | At most N endpoints whose details (`getEntityInfo` / `getManagedEndpointDetails`) are fetched per details run (`0` = details lane off) |
| `INVENTORY_DETAILS_REFRESH_MIN` | `5` | Details backfill every N minutes (no console call when nothing is due) |
| `INVENTORY_DETAILS_TTL_MIN` | `10080` | Re-fetch details older than this (7 days); never-fetched hosts always go first |
| `INVENTORY_DETAILS_BUDGET_SEC` | `120` | Wall-clock budget of one details run; no further call starts once it is spent (the rest waits for the next run) |
| `INVENTORY_PRESENCE_REFRESH_MIN` | `30` | Presence lane: live online check (`getEntityInfo`, one per host) of the hosts that waiting file/upload requests target, every N minutes (`0` = off; no console call when nothing waits) |
| `INVENTORY_PRESENCE_MAX_HOSTS` | `50` | Watched hosts checked per presence run (least recently observed first) |
| `INVENTORY_PAGE_DELAY_MS` | `150` | Pause between list pages / details calls (console rate limit; the Public API client also keeps ≤ 10 requests/s) |
| `INVENTORY_PAGE_SIZE` | `100` | Rows per list page (max 100) |
| `INVENTORY_MAX_PAGES` | `500` | Hard page cap per sweep; a capped sweep deletes nothing |
| `PRESENCE_DB_PATH` | `DATA_DIR/presence.db` | Presence history SQLite file (weekday-hour buckets, transitions), apart from the hostname index so it can be wiped, rotated or backed up on its own; the current state per host stays in `INVENTORY_DB_PATH`. The first start of this version moves the history out of `inventory.db` once (one `[presence] presence history moved` log line). If the file cannot be opened the index keeps working, presence history is not recorded and the Status page says so |
| `PRESENCE_ENABLED` | `true` | Host presence tracker: every sweep records each host's online flag per weekday-hour (`false` = stop recording; stored stats stay readable) |
| `PRESENCE_TRANSITIONS_PER_HOST` | `200` | Online/offline transitions kept per host (newest) |
| `PRESENCE_TIMEZONE` | `UTC` | IANA zone of the weekday/hour buckets and labels, normally the operators' zone (e.g. `Europe/Amsterdam`); also the default of `PRESENCE_LASTSYNC_TIMEZONE` and `DIGEST_TIMEZONE`. Set it before the first sweep: the stored buckets carry no zone, so changing it later mixes old and new hours until the history is rebuilt |
| `PRESENCE_LASTSYNC_TIMEZONE` | `PRESENCE_TIMEZONE` | The console's own local zone: its times carry no offset (`2025-07-24T13:14:52`), so agent sync times, console activity, the console tasks window and the date in the remove-from-isolation task name are read and written in this zone. Set it to the zone your console reports times in |
| `DASHBOARD_REQUIRE_AUTH` | `false` | `true` = 401 without an `X-Authentik-Username` header |
| `DASHBOARD_USER_GROUP` | *(empty)* | Group required to use the dashboard |
| `DASHBOARD_ADMIN_GROUP` | `edr-admins` | Group that sees all requests and the audit log |
| `AUTHENTIK_LOGOUT_URL` | `/outpost.goauthentik.io/sign_out` | "Sign out" link |
| `DASHBOARD_DB_PATH` | `DATA_DIR/dashboard.db` | Dashboard SQLite file (requests + audit) |
| `QUARANTINE_DB_PATH` | `DATA_DIR/quarantine.db` | Quarantine tab SQLite file: one row per record of the last 30 days (filters, sort, paging and facets run in SQL) and the lane's state and progress (a cache; deleting it costs one first pass). The single-value list of earlier builds is dropped on the first start (one first pass). Builds 27a2d3e / a61b626 kept these two tables in `dashboard.db`; they are dropped from there on start |
| `RULES_DB_PATH` | `DATA_DIR/rules.db` | Rules page SQLite file: the custom detection rules (criteria, queries, owner name), the scanned incidents (number, status, score, host) and the rule ↔ incident links |
| `ACTIVITY_DB_PATH` | `DATA_DIR/activity.db` | Console activity SQLite file: the console's user-activity records, remote-shell sessions and their session logs (personal data of console users and terminal transcripts) |
| `TAGS_DB_PATH` | `DATA_DIR/tags.db` | Bulk tag editor SQLite file: tag operations (previews, state, who requested them) and their per-host results (before / expected / observed tags) |
| `TAGS_WRITE_ENABLED` | `true` | Bulk tag editor kill switch: `false` = every tag write route (host-list validation, preview, start, cancel, revert, rename, delete) answers 403 `tags_write_disabled`, `/dashboard/api/tags/write-status` says so, and a queued / running operation waits without writing |
| `TAGS_BATCH_SIZE` | `50` | Bulk tag editor: hosts per write + read-back batch (1 to 100) after the first batch, which is always one host (the canary) |
| `TAGS_VERIFY_TIMEOUT_SEC` | `90` | Bulk tag editor: seconds a batch's read-back waits until every host shows exactly the expected tags (first read after 5 s, then every 5 s; 15 to 900); a mismatch or the timeout stops the operation, nothing after it is written |
| `TAGS_MAX_HOSTS_PER_OPERATION` | `2000` | Bulk tag editor: most hosts one operation may select (1 to 10000); a pasted host list may hold twice as many entries (at least 5,000) |
| `TAGS_OPERATION_RETENTION_DAYS` | `365` | Bulk tag editor: days finished operations are kept (`0` = forever; the store never prunes with a cutoff less than a day in the past) |
| `ERROR_LOG_DB_PATH` | `DATA_DIR/errors.db` | Error log SQLite file (see [Error log](#error-log)) |
| `ERROR_LOG_RETENTION_DAYS` | `90` | Errors not seen for this many days are deleted (`0` = keep until the group cap) |
| `ERROR_LOG_MAX_GROUPS` | `2000` | Distinct errors kept; past it the least recently seen are deleted (10 to 100000) |
| `ERROR_LOG_MAX_SAMPLES` | `5` | Recent occurrences (full message, context, stack, version) kept per error (1 to 50) |
| `DASHBOARD_SYNC_INTERVAL_MS` | `5000` | Queue → dashboard status sync interval |
| `DASHBOARD_PUBLIC_DIR` | auto | Static UI directory override |
| `DASHBOARD_THEME` | `gravityzone` | Dashboard look: `gravityzone` (the console's palette, Montserrat/IBM Plex Sans, flat 2 px panels) or `brick` (muted brick-red); served as `/dashboard/theme.css`, exposed as `theme` in `/dashboard/api/me`; unknown values fall back to `gravityzone` |
| `MAIL_ENABLED` | *(unset: on when `SMTP_SERVER` is set)* | Mail the requester when a request is ready / failed / expired (see [Mail notifications](#mail-notifications)); `false` keeps the relay for test mails only |
| `MAIL_LOG` | *(unset)* | `verbose` prints the SMTP conversation of every send to the console (commands and replies, so also the MAIL FROM / RCPT TO addresses and the AUTH user name; never the password, never the message itself). Test mails always print it; failed sends and every HTTP error response (`[http] <status> ...`) are logged regardless |
| `SMTP_SERVER` | *(unset)* | Relay host (e.g. `postfix`); unset = no mail |
| `SMTP_PORT` | `25` | Relay port (whole number) |
| `SMTP_SECURE` | `true` on port 465, else `false` | Implicit TLS |
| `SMTP_ENABLE_STARTTLS_AUTO` | `true` | Upgrade with STARTTLS when the relay offers it; `false` = never (plain internal postfix) |
| `SMTP_AUTHENTICATION` | `none` | Anything but `none` (e.g. `login`, `plain`) with `SMTP_USER_NAME` authenticates; the method is the one the relay offers |
| `SMTP_USER_NAME` | *(unset)* | Relay user |
| `SMTP_PASSWORD` | *(unset)* | Relay password; a value starting with `/` is a file (Docker secret) read at startup, a missing file counts as unset |
| `SMTP_DOMAIN` | host name | EHLO/HELO name |
| `SMTP_TLS_INSECURE` | `false` | Skip the relay's certificate check (last resort; `NODE_EXTRA_CA_CERTS` already trusts an internal CA) |
| `EMAIL_FROM_ADDRESS` | `BitDefender Helper tool <bdhelper@localhost>` | From header (bare address or `Name <address>`); the relay must accept its domain |
| `SMTP_CONNECTION_TIMEOUT_MS` / `SMTP_GREETING_TIMEOUT_MS` / `SMTP_SOCKET_TIMEOUT_MS` | `15000` / `15000` / `60000` | Relay timeouts |
| `MAIL_BASE_URL` | *(unset)* | Public URL of the service for the link in the mail (`<url>/dashboard/requests/<id>`); unset = no link |
| `MAIL_BCC` | *(unset)* | Copy of every notification (comma-separated), e.g. an ops mailbox |
| `MAIL_SUBJECT_PREFIX` | `[bdhelper]` | Subject prefix |
| `DIGEST_ENABLED` | `false` | Daily SOC digest mail (see [Daily SOC digest](#daily-soc-digest)); needs `SMTP_SERVER` and `DIGEST_RECIPIENTS` |
| `DIGEST_TIME` | `07:30` | Time of the digest, wall clock in `DIGEST_TIMEZONE` (`HH:MM`; DST handled) |
| `DIGEST_TIMEZONE` | `PRESENCE_TIMEZONE`, else `UTC` | IANA zone of `DIGEST_TIME`, of the digest's calendar day and of the times in the mail |
| `DIGEST_RECIPIENTS` | *(unset)* | The digest's only recipients: plain addresses, comma or semicolon separated (invalid entries are left out with a warning naming their position) |
| `DIGEST_SKIP_WEEKENDS` | `false` | No digest on Saturday and Sunday (calendar of `DIGEST_TIMEZONE`) |
| `DIGEST_INCLUDE_ORGANIZATION_INCIDENTS` | *(= `MCP_INCLUDE_ORGANIZATION_INCIDENTS`)* | Count organization (XDR) incidents too |
| `DIGEST_CATCH_UP_HOURS` | `6` | Service down at `DIGEST_TIME`: the digest is still sent up to this many hours later (1-23), otherwise that day is skipped |
| `DIGEST_MAX_ATTEMPTS` / `DIGEST_RETRY_MIN` | `3` / `15` | Tries per day when the console read or the send fails, and minutes between them (inside the catch-up window) |
| `DIGEST_ON_FAILURE` | `notice` | After the last failed console read: `notice` = a short "digest unavailable" mail with the reason, `skip` = no mail (logged either way) |
| `DIGEST_DB_PATH` | `DATA_DIR/digest.db` | The digest's SQLite file: the per-day send record and the Status card's preview / send requests |
| `INTERNAL_API_BASE` | `http://127.0.0.1:${PORT}` | Only for the HTTP fallback ports (the server wires the dashboard in-process) |
| `MCP_ENABLED` | `false` | MCP endpoint (`POST /mcp`, OAuth bearer tokens; see [MCP (OAuth)](#mcp-oauth)); `false` mounts nothing (404) |
| `MCP_RESOURCE_URL` | *(required when enabled)* | Public URL of the endpoint, e.g. `https://bdhelper.example.com/mcp`: the Authentik client id and the tokens' `aud`; the metadata and `WWW-Authenticate` URLs are built from it |
| `MCP_ISSUER` | *(required when enabled)* | Exact `iss` of the provider's tokens (per-provider issuer `https://auth.example.com/application/o/<slug>/`, trailing slash included) |
| `MCP_JWKS_URL` | *(required when enabled)* | The provider's JWKS (`https://auth.example.com/application/o/<slug>/jwks/`), https only (plain http to localhost only); unreachable = 503 |
| `MCP_AUDIENCE` | `MCP_RESOURCE_URL` | Value the token's `aud` must contain |
| `MCP_REQUIRED_SCOPE` | `bdhelper-mcp` | Scope the token must carry (403 `insufficient_scope` otherwise); empty = none |
| `MCP_ALLOWED_ALGS` | `RS256,ES256` | Accepted signature algorithms; asymmetric only (HS* and `none` are refused, also as a setting) |
| `MCP_CLOCK_SKEW_SEC` | `30` | Tolerance on `exp` / `nbf` (0 to 300) |
| `MCP_USER_GROUP` | *(empty)* | Extra group required on top of `DASHBOARD_USER_GROUP` (both must hold; `DASHBOARD_ADMIN_GROUP` members always pass) |
| `MCP_ALLOWED_ORIGINS` | *(none)* | Browser origins (`https://chat.example.com`) or host names allowed in an `Origin` header; a request without `Origin` (server to server) always passes |
| `MCP_ALLOWED_HOSTS` | *(none)* | Host names accepted besides the host of `MCP_RESOURCE_URL`, e.g. `bdhelper` when LiteLLM calls the service by its internal name; a refused Host is logged with its value |
| `MCP_RATE_LIMIT_PER_MIN` | `120` | Requests per user (token `sub`) per minute; 0 = off |
| `MCP_BODY_LIMIT` | `512kb` | Body limit of `POST /mcp` (1kb to 16mb; a non-JSON body is refused with 415) |
| `MCP_TOOL_TIMEOUT_MS` | `45000` | Wall-clock limit of one tool call (below Traefik's 60 s read timeout) |
| `MCP_LIVE_SEARCH_ENABLED` | `false` | `true` registers the Live Search tools (`run_live_query`, `get_live_query_results`, `list_live_queries`). **Live Search runs SQL on the endpoints it names: the one MCP feature that acts on endpoints.** Off (any other value): the tools are absent from `tools/list`; another value than true / false also prints one `[mcp] [CONFIG]` line. See docs/mcp.md, *Live search* |
| `MCP_LIVE_SEARCH_MAX_ENDPOINTS` | `5` | Endpoints one `run_live_query` may target (1-50). Hosts are always named; never every endpoint |
| `MCP_LIVE_SEARCH_MAX_RUNS` | `5` | `run_live_query` runs per user (token `sub`) per 10 minutes (1-100), counted from the audit table too (survives restarts), on top of `MCP_RATE_LIMIT_PER_MIN` |
| `MCP_USAGE_RETENTION_DAYS` | `31` | Days the argument previews (`args_preview`, schema `issues`) of failed MCP calls stay in the audit events (hourly sweep; the events themselves stay); `0` = no age limit. Another value: 31 plus one `[mcp-usage] [CONFIG]` line |
| `MCP_WRITE_ACTIONS_ENABLED` | `false` | `true` registers the write-back proposal tools (`propose_incident_note`, `propose_incident_update`) and the dashboard's *Assistant actions* API. **The tools never write**: they store a proposal; a person approves it on `/dashboard/actions/<id>`, which sends the one console write. Off: the tools are absent and `/dashboard/api/actions` answers 404. See docs/mcp.md, *Write actions* |
| `MCP_WRITE_ACTIONS_TTL_MIN` | `30` | Minutes a proposal can be approved (5-1440); later it is `expired` |
| `MCP_WRITE_ACTIONS_MAX_PENDING` | `10` | Pending proposals per user at one time (1-100) |
| `MCP_WRITE_ACTIONS_MAX_PER_HOUR` | `20` | Proposals per user per hour (1-500) |
| `MCP_WRITE_ACTIONS_RETENTION_DAYS` | `31` | Days a decided action (done / failed / unknown / rejected / expired) stays in `pending_actions` (0-3650, `0` = keep forever); the audit events stay |
| `MCP_RESPONSE_ACTIONS_ENABLED` | `false` | With `MCP_WRITE_ACTIONS_ENABLED=true`: registers `propose_response_action` (kill process, quarantine file, add a SHA-256 to the company Blocklist, isolate, remove isolation; administrators only, one host per action, the approver types the host name). All five are enabled from live console captures (docs/mcp.md, Response actions) |
| `MCP_RESPONSE_ACTIONS_MAX_PENDING` | `2` | Pending response actions per administrator (1-10) |
| `MCP_RESPONSE_ACTIONS_MAX_PER_HOUR` | `3` | Response-action proposals per administrator per hour (1-50) |
| `MCP_RESPONSE_ISOLATE_DENY_HOSTS` | empty | Hosts never isolated through MCP: comma / space separated globs (`*`, `?`; letters, digits, `. _ -`) over host name, short name and FQDN, case-insensitive; checked at proposal and at approval. An entry that is not understood refuses every isolation (`[CONFIG]` warning) |
| `MCP_INCLUDE_ORGANIZATION_INCIDENTS` | `false` | `false`: `list_incidents` without `type` (and without `host`) lists endpoint (EDR) incidents only, filtered by the console (`type` filter `[2]`); `true`: organization (XDR) incidents too. An explicit `type` always wins; host-scoped lists, `get_incident` / `investigate_incident` and the dashboard are not affected. Another value: the default plus one `[mcp] [CONFIG]` line |
| `MCP_COMPANION_MISP_SERVER` | *(empty)* | Workflow prompts: the threat-intel MCP server's name as the chat client shows it (e.g. `misp`); empty = generic wording ("a threat-intelligence tool ..."); `none` = not connected, the step is reported as not checked. bdhelper never calls it. See docs/mcp.md, *Prompts* |
| `MCP_COMPANION_SPLUNK_SERVER` | *(empty)* | Same, for the log-search server (e.g. `splunk`) |
| `MCP_PROMPT_COMPANION_HINTS` | *(empty)* | One line of operator guidance added to the workflow prompts (e.g. which index holds endpoint logs); control characters stripped, cut at 500 characters |
| `DEBUG_HAR_STYLE` | `false` | HAR-style request/response log entries |
| `DEBUG_LOG_HEADERS` | `false` | Log headers |
| `DEBUG_LOG_BODIES` | `false` | Log bodies (may contain sensitive data) |
| `DEBUG_LOG_TIMING` | `false` | Log timings |
| `DEBUG_LOG_WEBSOCKET` | `false` | Log WebSocket messages |
| `DEBUG_LOG_COOKIES` | `false` | Log cookie changes |
| `DEBUG_MAX_BODY_SIZE` | `50000` | Max logged body size |

Docker secrets, two conventions: set the variable to the path of a mounted secret (`BITDEFENDER_MFA_SEED=/run/secrets/BDHELPER_BD_MFA_SEED`) and the file contents are used; or leave it empty and `/run/secrets/<NAME>` (same name as the variable; directory overridable with `SECRETS_DIR`) is used when present. A ready-made Swarm stack with Traefik and Authentik labels is in `deploy/swarm/bdhelper.yml`.

## Hostname index

A local SQLite inventory (`INVENTORY_DB_PATH`) of every endpoint the console lists, refreshed in the background, so host search is instant and fuzzy and device resolution rarely needs the console.

- **Endpoints lane** (every `INVENTORY_REFRESH_MIN`, first run right after start when the index has never synced): pages through `ProtectedEntitiesEPS.readRecordsNirvana` under the company root (the Network page request with `filter: []`), `INVENTORY_PAGE_SIZE` rows per page, `INVENTORY_PAGE_DELAY_MS` between pages, at most `INVENTORY_MAX_PAGES` pages. Every row is upserted (typed columns plus the full record as JSON). Hosts that are no longer listed are deleted **only** when the sweep saw the whole list: an error, the page cap, an empty first page or a list that changed size mid-walk make it partial (a changed list prunes only hosts also missing from the previous complete sweep). A failed sweep never empties the index.
- **Details lane** (every `INVENTORY_DETAILS_REFRESH_MIN`): `ProtectedEntities.getEntityInfo` for at most `INVENTORY_DETAILS_PER_SYNC` hosts and `INVENTORY_DETAILS_BUDGET_SEC` seconds per run, never-fetched first, then those older than `INVENTORY_DETAILS_TTL_MIN` (failed fetches are retried after the TTL too); nothing due = no console call. At the defaults (50 hosts per 5 minutes, about 14k a day) a fleet of tens of thousands of endpoints is backfilled in a day or two; after that a 7-day TTL re-fetches about a seventh of the hosts a day. Keeps logged-in users, parent group, policy and tags, and rebuilds the user token index (`jdoe@corp.example` → `jdoe@corp.example`, `jdoe`). The list rows already carry `endpointUsers`, so user search works before the details lane gets to a host.
- **Presence lane** (every `INVENTORY_PRESENCE_REFRESH_MIN`): `getEntityInfo` for up to `INVENTORY_PRESENCE_MAX_HOSTS` hosts that pending queue jobs (file retrieval and upload) target, least recently observed first. Each answer updates the host's online flag and last sync in the index and its presence state and transitions (so "currently offline", "last online" and the transition-based ETA stay current between sweeps); it does **not** add weekday-hour bucket samples, because hosts are watched precisely while they are offline and would skew their own pattern. The captured console traffic has no cheaper fleet-wide online sample: `readRecordsNirvana` has no column selection or online filter and is only ever called with `limit: 100`, and no count or summary RPC carries online state.
- **Tags lane** (right after every good sweep, otherwise every `INVENTORY_REFRESH_MIN`; `POST /api/inventory/sync {lane: "tags"}` on demand): the GravityZone tag catalogue, `GzTags.readRecords` (all types: `0` custom, `1` automatic, as the console's own constants name them) page by page, plus the company's tag limit (`getMaxAllowedCompanyTagsForCompany`; it counts both types). It never logs in (its calls wait for the shared session) and logs counts only. A read whose count changed during the walk or did not match removes nothing. The tags each host carries come with the sweep itself (`specifics.gzTagIds` of every list row, custom and automatic) and are kept in `endpoint_tags` in the same transaction as the host row, pruned with it; a console row without the field counts as "no tags" (the sweep stats and the verification report say how many rows lacked it). The Public API source carries no tags, so the lane is off there. The **Tags** page (`/dashboard/tags`) lists every tag with its type, description, host count (usage bar, online part darker), online hosts and last change, with tiles for the tags used out of the limit, hosts without tags and tags on no host; a tag opens the Hosts list filtered by it. The Hosts list shows a Tags column (from 1280 px; chips, `+N`), a tag filter above it (each tag picked narrows to hosts with ALL of them; *Without tags*), and the tags in the host panel. Admins with tag changes on get a **Bulk** button next to the search: off by default (no checkbox column, no selection bar); on (`?bulk=1`, restored on load; the Tags page's `?edit=` preset turns it on too) hosts can be multi-selected (page, or every host matching the filters; the selection is not in the URL and a filter change clears it) and the bar offers **Edit tags…** and **Paste a host list**; turning it off clears the selection.
- **Bulk tag editor (dashboard, admins, `TAGS_WRITE_ENABLED`).** Pick hosts on the Hosts page (**Bulk**, then tick them, or *Select all N matching hosts*: the current filters are sent and resolved by the server), then **Edit tags…**: choose custom tags to add (or new names, checked as you type: at most 40 characters, not an existing name in any case, within the company's tag limit) and custom tags to remove; automatic tags are shown greyed and never changed. **Preview** is mandatory: totals per tag (will gain / already has, will lose / does not have), skipped hosts with the reason, every host's tags before → after (paged), the policy notice (assignment rules can match on tags) and the note that the first host is written alone and read back before any other. Typing the number of hosts starts the operation; its page (`/dashboard/tags/operations/<id>`, reload-safe) shows progress, the batch count, *first host verified*, **Cancel** (between batches), the safety stop with the host, its expected and observed tags, per-host results (filter by result), warnings, the **CSV report** and **Revert…** (the inverse per host, through the same preview and confirmation). On the Tags page admins get *Add to hosts…* / *Remove from hosts…* (they open the Hosts list with that tag preset in the editor), *Edit* (name, description; hosts keep the tag) and *Delete* (offered for custom tags on no host; the server re-checks on the console and its refusal is shown), plus the **Operations** list (`/dashboard/tags/operations`). **Paste a host list** (`/dashboard/tags/host-list`; button on the Tags page header and in the Hosts page's bulk bar, *Add to a pasted list…* per custom tag, and a link in the Hosts page's *Pick the hosts…* hint) is the third way to choose hosts: one host per line (name, FQDN or IP; commas, semicolons and tabs also separate, so a spreadsheet column or a CSV line works; surrounding quotes, blank lines and `#` lines are ignored), then **Validate** (`POST /dashboard/api/tags/host-list/validate`, local host index only, never the console). Matching is exact and case-insensitive on the host name or FQDN; only when nothing matches exactly does an FQDN match a host stored by its short name (whose FQDN is unknown or has no domain) and a short name match a host whose name or FQDN is that name plus a domain; an IPv4 / IPv6 address matches the host's IP (the one the console lists). There is no fuzzy matching, and MAC addresses are not in the index (reported as invalid). Each entry shows *matched* (with the host), *not found*, *ambiguous* (several hosts: tick the ones meant, or leave the entry out; not-eligible ones cannot be ticked), *duplicate* (same text, or the same host by another name: counted once), *not eligible* (the preview's own skip reasons: not managed, security appliance, not an endpoint; the company check is left to the preview) or *invalid*, with counts on top (click to filter), *Copy the not-found entries*, and the index age. Fix the text and validate again; a changed list must be validated before **Edit tags on N hosts…**, which opens the same editor, preview, typed count and operation as above (at most `TAGS_MAX_HOSTS_PER_OPERATION` hosts). The filter and page are in the URL (`?show=…&page=…`, plus `?edit=add:<tag id>` to preset a tag); the pasted text and the last result never are: they stay in the browser tab (sessionStorage). Each validation is audited as *Host list validated* with counts only, and shares the per-user rate limit of the other tag write routes. Non-admins, and everyone while `TAGS_WRITE_ENABLED=false`, see no write controls. What was typed in the editor stays in the browser tab (sessionStorage) until the operation starts, so a sign-in that ends mid-dialog loses nothing.
- **Cadence and cost**: one sweep reads one list page of ~330 KB per 100 endpoints. For 10,000 endpoints, every 6 h (the default) that is ~400 RPCs / ~130 MB a day, hourly ~2.4k RPCs / ~0.8 GB, every 15 minutes ~9.6k RPCs / ~3.2 GB; scale linearly for tens of thousands of endpoints. The index counts as fresh for 2 × `INVENTORY_REFRESH_MIN`; state-changing callers confirm every hit live, and a host the index does not know yet falls back to the live console search, so a long interval delays only new hosts in search. A schedule persisted under a longer interval is pulled in after a config change.
- **Source.** See [Hostname index sources](#hostname-index-sources): with a Public API key the lanes call the documented API instead (`getNetworkInventoryItems` / `getManagedEndpointDetails`), with the same prune and backoff rules.
- **Single flight.** Each lane takes a claim in the `inventory_state` table with a 30 s heartbeat, so two replicas sharing the file never sweep at the same time; a claim without a heartbeat for 5 minutes is taken over.
- **Session.** The lanes use the shared console client (login on demand). If the login or a sweep fails they retry with backoff (30 s, doubling, up to the lane interval) while the index keeps serving its last data. `stale` is set when the last good sweep is older than 2 × `INVENTORY_REFRESH_MIN`.
- **Resolution.** `resolve()` (every `{id}` route, the queues, the dashboard) asks the index first, but only while it is fresh (a stale index is never used). Read-only lookups take a unique id, exact name/FQDN, IP or name/FQDN prefix match from the index (`source: "index"`; its online state is as of the last sweep, for display only). State-changing callers (exec, upload, download, queue submit/execute: exact matches only) confirm the index candidate with a live `getEntityInfo` whose name/FQDN/id must still match the request, and get the live record including `isOnline` (`source: "index+live"`), so a re-imaged machine that reuses a hostname is never targeted by its old id. A miss, a duplicate, a mismatch or an RPC error falls back to the live console search (`source: "live"`), exactly as before.
- **Host presence tracker.** Each full sweep also records, in the same transaction per page, one sample per host that carries an online flag: `host_presence_hourly` (online / total samples per weekday-hour bucket in `PRESENCE_TIMEZONE`, at most 168 rows per host), `host_presence_transitions` (first observation and every flip, newest `PRESENCE_TRANSITIONS_PER_HOST` kept) and `host_presence_state` (last state, last online/offline). `GET /api/inventory/hosts/{id}/presence` turns that into typical windows (consecutive hours with an online ratio ≥ 0.6 over ≥ 2 samples, labelled like `Mon–Fri 08:00–18:00`), a per-weekday uptime and an ETA: the first hour in the next 7 days with ratio ≥ 0.5 over ≥ 3 samples (basis `bucket`, confidence = its ratio), else the median hour of the recent online transitions (basis `transition`, half confidence), else none. With hourly sweeps a weekday-hour bucket gains one sample a week, so while a bucket is too thin for a rule, the same hour pooled over its day class stands in (Mon–Fri together, Sat–Sun together; basis `pooled`, confidence 0.8 × the pooled ratio, `typicalBasis` `pooled`/`mixed`): a first label and ETA after a few working days instead of three weeks. Once the bucket itself has the minimum samples it alone decides, also when its ratio is low (it vetoes its pool), so the per-weekday pattern sharpens as it fills. The ETA takes the first hour that qualifies either way. Each sweep row's agent sync time (`lastSync`, shown as "Last seen (agent sync)") sharpens offline observations without extra console calls: a host seen offline whose sync is newer than the previous sample and the stored last-online time gets that sync as its last online time, an online→offline flip is stamped at the sync instead of the sweep time, and a host offline in two sweeps that synced in between gets an offline transition at the sync (the end of an online episode the sweeps missed; its start is unknown and not recorded). Sync times are read in `PRESENCE_LASTSYNC_TIMEZONE`; ones more than 10 min after the page was read (or on a wall-clock time a DST change skipped) are ignored, ones after the sweep start are clamped to it; online observations never take their time from the sync (it lags by the agent's sync interval), and no bucket sample is ever derived from it, so the weekday-hour ratios stay one unbiased sample per sweep. The presence lane applies the same rule. The dashboard shows it under a request **waiting for host** ("Usually online Mon–Fri 08:00–18:00 · next likely today 08:00 (82 %)" or "no pattern yet (n samples)"), in the host picker for offline hosts, and as a 7-day bar in the request details. A host pruned from the index loses its presence rows. The Public API listing has no online flag on most items, so with that source the tracker only fills for items that carry `state`.
- **Dashboard.** The host search box and `GET /dashboard/api/hosts` (HTTP fallback) read `/api/inventory/hosts?q=` first (online dot, OS, last seen, last user) and fall back to the live search when the index has nothing. The **Hosts** tab (`/dashboard/hosts`, a host opens at `/dashboard/hosts/<id or hostname>`) lists, sorts and filters the index in the database query (every column header sorts, nulls last; filters for online state, OS family, last seen within / not seen for, details state, group, logged-in user, waiting requests, shown as removable chips with the result count and per-option counts; the whole view, page included, is in the query string, so reload, Back and shared links keep it); a row opens a drawer with every field and a *Request file from this host* button that prefills the request form. The status page shows an **Inventory** card (total, online, stale, last sync, details coverage).

### Hostname index sources

`INVENTORY_SOURCE` picks where the lanes read from; `GET /api/inventory/status` reports it as `source` (`public-api` | `console`) plus `sourceDetail`, and the dashboard's Inventory card says "via Public API" or "via console".

| `INVENTORY_SOURCE` | Lanes read from |
|---|---|
| `auto` (default) | the Public API when `BITDEFENDER_API_KEY` (or `ENRICHER_BITDEFENDER_API_KEY`) is set, else the console RPCs |
| `public-api` | the Public API only; without a usable key the index stays idle (the state report says why) |
| `console` | the console's internal RPCs through the logged-in web session (the behaviour before the Public API source) |

- **Public API** (preferred: documented, stable, no web-session login). JSON-RPC 2.0 over HTTPS, `POST <BITDEFENDER_API_URL>/api/v1.0/jsonrpc/network`, `Authorization: Basic base64(<key>:)`. Endpoints lane: `getNetworkInventoryItems` with `filters.type.computers` + `filters.depth.allItemsRecursively` (the whole group tree as one flat list, 100 per page; a console that rejects `perPage` with those filters is retried without it). If that listing fails on page 1 the sweep falls back to `getEndpointsList`, which only covers the default root container, so such a sweep is marked partial and **never prunes**. Rows: `protectedEntityId = endpointId = item.id`, name (label fallback), FQDN, IP, OS, managed flag, the API item as `raw`. Details lane: `getManagedEndpointDetails` (`includeLastLoggedUsers`) for logged-in users (user search tokens), group, policy, agent and malware status, plus the live state the list lacks (`state` 1 online / 2 offline, `lastSeen`); `-32602` (not a managed endpoint) marks the row and retries it after the TTL. Requests are spaced to ≤ 10/s per key; 429 and 5xx are retried with backoff (`Retry-After` honoured); 401/403 fail the run (key wrong / API not enabled). Proxy: decided per API host with `HTTP(S)_PROXY` / `NO_PROXY` (CONNECT tunnel), unlike the console client, which is always direct: the cloud API usually needs the proxy, an on-prem console host belongs in `NO_PROXY`.
- **Runs without the console.** The Public API source starts even when `BITDEFENDER_USERNAME` / `_PASSWORD` / `_MFA_SEED` are missing, and `/api/inventory/*` stays reachable then, so the **Hosts** tab works before the console login does. Resolution is unchanged: read-only lookups use the index; state-changing callers still confirm the candidate live through the console when it is configured (the Public API id is tried as protected entity id and as endpoint id). Without a configured console an exact index hit is taken as authoritative (`source: "index"`), though every console-backed route answers 503 in that state anyway.
- **One secret shared with another tool.** If another service already reads the key as `ENRICHER_BITDEFENDER_URL` / `ENRICHER_BITDEFENDER_API_KEY` (with the key value being a path such as `/run/secrets/bitdefender_api_key`), both names are accepted here as aliases and a `/run/secrets/...` path value is read from the file; or mount the same Swarm secret under our name (`source: bitdefender_api_key`, `target: BITDEFENDER_API_KEY`, see `deploy/swarm/bdhelper.md`).
- **Check it.** Run the connectivity chain (`GET /api/diagnose/connectivity`), which appends an `api_key` step whenever a key is configured: DNS/TCP/TLS to the API host (TCP to the proxy when one applies), then `getApiKeyDetails` with the enabled APIs (the index needs `network`).

## Storage quota and retention

Retrieved files are kept as BLOBs in `queue.db` until someone downloads them, so the queue enforces a budget:

- **Retention** (`STORAGE_RETENTION_DAYS`, default 31): content of completed retrievals older than this is evicted.
- **Quota** (`STORAGE_QUOTA_BYTES`, default 2 GiB): while stored content exceeds the quota, the oldest completed jobs (by completion time, least recently downloaded first on ties) are evicted. The check also runs right after every completed retrieval. With a quota of `0` new retrievals are rejected.
- A sweeper runs at startup and every `STORAGE_SWEEP_INTERVAL_MS` (default 10 min).

Eviction drops only the content: the job row, its metadata and the dashboard request stay (status **evicted**, with reason `quota`, `retention` or `manual` and the time). Analysts can delete content early from the request details (`DELETE /dashboard/api/requests/{id}/content`, audit event `content_deleted`). This is separate from job expiry (`expiresInDays`, default `QUEUE_EXPIRES_IN_DAYS` = 14), which only limits how long a *pending* job keeps retrying; retention counts from completion, so a file retrieved on the last day of its window is still kept for the full retention after that. SQLite reuses freed pages, but the file only shrinks after `POST /api/queue/maintenance/vacuum` (or with `auto_vacuum=INCREMENTAL`, where an incremental vacuum runs after each eviction).

## Security

- Command execution is off until `ALLOW_EXEC=true`. Remote paths are validated (no `..`, control or shell metacharacters).
- TLS certificates are verified unless `BITDEFENDER_TLS_INSECURE=true`.
- Logs never contain passwords, TOTP codes, the MFA seed, cookies or csrfTokens (structural redaction).
- User commands and remote paths are logged as length + sha256 prefix only; the full text is logged (redacted) only at `LOG_LEVEL=trace`.
- The download existence precheck (`DOWNLOAD_PRECHECK_PATH`) types a fixed, read-only command (`Test-Path -LiteralPath '…'` / `test -e '…'`) around an allowlisted, quoted path. It is not gated by `ALLOW_EXEC` because it never runs user-supplied commands.
- `/api/diagnose` is off by default, token-gated, rate-limited (10/min per IP) and sends no CORS headers.
- **The REST API has no authentication of its own.** The service must be reachable only through the Traefik forward-auth middleware; do not publish port 3000 outside the proxy network.

## File request dashboard

A web UI at **`/dashboard`** for analysts who need a file from a managed desktop: search the host, enter the path and an optional reason, submit. The request goes into the file retrieval queue (in-process), so the file is fetched as soon as the host comes online. The dashboard shows live status (queued, waiting for host, retrieving, ready, failed, cancelled, expired), attempts and next retry, and offers **Download** when ready. Every request records who asked (Authentik username, name, email); every action is written to an audit trail. The UI is plain HTML/JS/CSS with a strict CSP; it uses its own SQLite file (`DASHBOARD_DB_PATH`).

Identity comes from the headers Authentik forward-auth injects through Traefik: `X-Authentik-Username`, `-Name`, `-Email`, `-Groups` (separated by `|`) and `-Uid`.

- `DASHBOARD_USER_GROUP` gates the dashboard; `DASHBOARD_ADMIN_GROUP` members see and cancel all requests and read the audit log. Regular users only see their own requests.
- Without an `X-Authentik-Username` header a request is *direct access* (anonymous, admin rights) unless `DASHBOARD_REQUIRE_AUTH=true`, which returns 401.
- Error responses carry only `{error, code?}` (plus per-field messages on validation errors).
- **Look**: `DASHBOARD_THEME=gravityzone` (default) styles the dashboard like the GravityZone console it fronts (primary blue `#009ee0`, red accent, flat white panels on light grey, `#f2f2f2` grid headers, Montserrat headings and IBM Plex Sans body text, both SIL OFL 1.1 and vendored under `public/vendor/fonts/`, with a dark variant); `brick` keeps the original muted brick-red look. Only colours, type and shapes are borrowed, no logos or names. It is an ops setting, not a UI toggle.
- **Navigation** is one bar in which every page is a direct link, always in the same place: line 1 holds the daily work (*Requests*, *Hosts*, *Tags*, *Quarantine*, *Rules*, *Console activity*, *Console tasks*, *Pending actions* with the number waiting for the viewer's approval: their own proposals, every user's for an admin; the link and its count are left out while `MCP_WRITE_ACTIONS_ENABLED` is not true, which `GET /dashboard/api/me` reports as `features.writeActions`, so the actions API is never asked then, and `/dashboard/actions` itself says the feature is off), then a fixed line break, line 2 (a little smaller) the status, admin and reference pages (*Status* with the health dot, *Errors*, *Verification*, *Daily digest*, *MCP usage*, *MCP briefing*, *Audit*, *API docs*; Errors, Verification, Daily digest and Audit for admins only). The current page follows the URL path (also on Back/Forward); every earlier link still works. The bar comes from one list, `NAV` in `public/components/edr-navbar.js` (pages in display order and one `BREAK` marker): a new page is one line there (its routes next to `PAGE_PATHS` in `src/dashboard/index.ts`; `tests/dashboard/nav.test.ts` fails for a route without a nav entry). Below 1366 px the brand shows its mark only, below 1100 px the links drop their icons (never their labels), below 900 px the links sit under the brand and wrap further.
- The **path** field grows with long paths (up to ~6 lines) and Enter submits; the requests table wraps paths to two lines; clicking a row opens its details below it (full path with a copy button, download, host presence, timeline).

**Paths** may be pasted with one pair of surrounding quotes (`"C:\Users\jdoe\Desktop\report.docx"`, as Explorer's *Copy as path* produces, or `'/home/u/x'`); the quotes are stripped everywhere a path enters (dashboard, `POST /api/queue/files`, `/api/devices/{id}/download`). Before downloading, the service checks through the shell that the path exists; a missing file fails the request immediately with **File not found** instead of retrying for days. Other errors that retrying cannot fix (access denied, is a directory, invalid path) also fail at once; offline hosts, session and WebSocket problems keep retrying.

**Status page** (`/dashboard/status`, navbar *Status*): console session (cached 15 s `getUserInfo` probe), queue worker, queue counts, server uptime/version, one progress bar per active request (queued 10 %, waiting for host 25 %, retrieving 40→95 % scaled by received bytes when the console sends a Content-Length, ready 100 %; failures keep the stage they reached in the danger colour) and the last 10 finished requests with their duration. Refreshes every 3 s unless *Pause refresh* is on. Admins see all requests, others their own.

**Health.** The navbar shows a dot next to *Status* (red = critical, amber = warning, none when healthy; the reasons are its tooltip), polled every 30 s from `GET /dashboard/api/health` while the tab is visible, on every page that shows the navbar. The Status page lists the reasons above its cards, critical first. Critical: console not configured, login blocked, boot login failed (not while it is still running), console unreachable (session probe error), remote shell unavailable while enforced, a queue worker not running with pending jobs, storage ≥ 95 %. Warning: console session stuck at 2FA, remote shell not checked yet (or unavailable but not enforced), hostname index stale, storage ≥ 80 %, queue worker stalled (tick more than 2 min overdue, or no new cycle for 30 min).

**Verification report** (admins, Status page; `/dashboard/status/verify` opens and runs it): *Run check* lists what the running process already knows (build, databases, boot login, background lanes, queue, storage, errors, mail) with one status dot per check; *Copy report* copies the plain-text version (`GET /dashboard/api/verify?format=text`) to paste to a developer. It never logs in or sends a console request, so it can be run any number of times; the text holds no user names, addresses, host names or paths. See "After a deploy" in [deploy/swarm/bdhelper.md](deploy/swarm/bdhelper.md).

**Firewall check** (admins, bottom of the Status page: *Check reachability*, `GET /dashboard/api/network`) tests, without logging in, whether the container can open the console, the SSO login host, the websocket host, the Public API host and the HTTPS proxy (DNS, TCP 443, TLS, HTTP), and shows a verdict per destination. See "Firewall check" in [DIAGNOSE.md](DIAGNOSE.md).

**Download flow** (read from the console's own v15670 client, `webcomponents/main.js`): on the remote-shell socket `rpc-json gzConsoleRemoteShell/validateDownloadPath {path, streamId}` → `{errorCode}` (0 ok, 2 not found = **File not found**, 5 access denied, 123 invalid name, 223 size limit, 267 relative path, 4306 empty folder); `RemoteShellActivity.prepareDownloadingProcess {streamId, path, password}`; the endpoint packs the path and uploads the archive to console storage and announces it on the stream as `stream-message {payload: {type: "remoteAccessUploadFinished", remoteAccessUploadFinished: {status, items: [{errorCode, pattern}], centralizedStorage: {httpResponse: {body: {files: [{id}]}}, error}}}}`; then `GET /storage/remoteAccess/<files[0].id>`. Failure statuses (`gather items failed`, `upload failed`, `aborted`) end the attempt with the item / storage error code (2 = path not found, permanent). The first live runs print every frame of this flow in the job log (`JOB_LOG`), redacted.

**Downloads are password ZIPs.** The console's archive (zip or 7z; its entry is the path without the drive letter, its name comes from `Content-Disposition`, e.g. `remote_shell_<HOST>_<ts>.7z`) is stored as received. The dashboard wraps it on download in a ZIP protected with `DOWNLOAD_ARCHIVE_PASSWORD` (default `infected`, the usual convention for malware samples) and the UI shows `ZIP · password: infected` with a copy button next to every Download button. The console itself is asked for no password unless `REMOTE_ARCHIVE_PASSWORD` is set: its UI only accepts 12+ complex characters, so `infected` is refused there. With `REMOTE_ARCHIVE_PASSWORD` set, the archive INSIDE the dashboard ZIP is protected with that password as well and the dashboard does not show it: hand it to the analysts separately (or leave it unset).

**Quarantine tab** (`/dashboard/quarantine`, navbar *Quarantine*): what the console's quarantine (Computers and virtual machines) holds, for the same analysts as file requests (`DASHBOARD_USER_GROUP`, not admin-only). Columns: quarantined (console time), host (links to the Hosts tab), file path, threat, status, size. Filters (text, host, threat, status, from/to date), sort and page live in the query string; a record opens in a side panel at `/dashboard/quarantine/<id>?on=<day>`. The console filters by date only, so everything else is filtered here. A background lane (started with the inventory lanes after the first valid console session; its calls never log in, without a session it waits for the next login) keeps the COMPLETE last 30 days in its own SQLite file (`QUARANTINE_DB_PATH`, default `./quarantine.db`), one row per record: a first pass reads the window newest first, at most `QUARANTINE_MAX_PAGES` (default 20) pages of 100 per 15 s tick, continued until it is all stored (a restart resumes where it stopped); then every `QUARANTINE_SYNC_INTERVAL_SEC` (default 300 s) a regular run reads the newest records and re-reads the days holding records whose status can still change (a retrieval, delete or restore pending), and every `QUARANTINE_FULL_PASS_SEC` (default 6 h) a full re-pass drops what the console no longer lists. At most `QUARANTINE_MAX_RECORDS` (default 50,000) are kept. The tab answers every window inside the last 30 days from that stored list at once (filters, sort, paging and the host / threat suggestions in SQL), also right after a restart; *Updated 3m ago* next to **Refresh** gives its age. While the first pass is still reading, the tab says so (*Showing 2,000 of about 7,400 — still loading the rest*, *still loading: … read* next to *Updated*) and takes the longer list as it grows. A list older than the interval is still served, and the lane is asked for a re-read that the page picks up a few seconds later; **Refresh** asks for it too. Failed reads back off (30 s doubling up to the interval); the Status page shows the lane (stored / total records, first pass complete, last read, next read, last error). Other date windows are read on demand and kept for `QUARANTINE_CACHE_MS` (default 60 s). **Retrieve** runs `validateRetrieveAction` and `retrieveQuarantineFile` with an archive name `bdh-<time>-<id>` and the password `QUARANTINE_ARCHIVE_PASSWORD` (default: `DOWNLOAD_ARCHIVE_PASSWORD`, else `infected`; never empty); the console then asks the endpoint for the file (it has to be online; in the captures it took under a minute) and the record goes to *Retrieved*. The tab follows it every 15 s and then offers **Download**: the console's archive served as-is when every ZIP entry is marked encrypted, otherwise wrapped in a password ZIP, so a sample never leaves unprotected. Archives the console holds for about 24 h; one made outside this dashboard (password unknown) has to be retrieved again here. Each retrieval request and each download is an audit event (`quarantine_retrieve`, `quarantine_download` with bytes and sha256) on the Audit tab and in the record's panel. Restore, delete and exclusions are not offered: use the console. The service account needs the console rights to view the quarantine and to retrieve quarantined files.

**Rules page** (`/dashboard/rules`, navbar *Rules*): the console's custom detection rules and the incidents each one raised, for every dashboard user (`DASHBOARD_USER_GROUP`; a rule's criteria name processes, files and paths, not secrets). Read-only: rules are created and changed in the console, and the service never calls `createRecords`, `updateRecords`, `removeRecords` or `startScan` (also refused by the diagnose endpoint). A background lane (`src/dashboard/rules-sync.ts`, started after the first valid console session, never logging in itself) keeps its own SQLite file (`RULES_DB_PATH`): every `RULES_SYNC_INTERVAL_SEC` it reads the rule list (`DetectionRules.readRecords`, or the Public API's `getCustomRulesList` with `RULES_SOURCE=public-api`; only a complete read replaces the stored list) and links incidents to rules. It reads the newest EDR incidents down to `RULES_INCIDENT_WINDOW_DAYS` (at most `RULES_INCIDENT_MAX_PAGES` pages), then the alerts of the ones that changed (at most `RULES_ALERT_READS_PER_RUN` per run). Each link records how it was made: `rule_id_filter` (the console's per-rule incident filter, *Detection Rule ID* = the rule id, exact and verified live; on by default, `RULES_INCIDENT_RULE_FILTER`), `alert_rule_id` (an alert carries the rule's id in `userDetectionRuleId`; its matched criteria, base64 JSON in `userDetectionRules`, are decoded defensively and shown as *unavailable* when they do not decode, logged once), or `alert_name` (fallback: an alert's name equals exactly one rule's name). A rule without incidents is normal. The list has search (name, description, criteria, EDR query, YARA text, owner, tags), filters (on/off, severity, type, with incidents), sortable columns, open / total incidents of the window and the last hit. A rule opens at `/dashboard/rules/<id>` with its fields, its conditions as a table, the EDR query or YARA source, automatic actions, and its incidents (number linking to `GET /api/incidents/<id>`, status, score, host linking to the Hosts page, last alert, how linked). Filters, sort and page are in the query string. The Status page card shows both parts of the lane. Limits: XDR incidents are linked only through the per-rule filter; a window busier than the page cap is scanned newest first (marked partial).

**Upload flow** (`POST /api/queue/uploads` with `destinationPath` = a folder on the endpoint): a remote shell is opened, `rpc-json gzConsoleRemoteShell/validateUploadPath {path, streamId}` → `{valid, errorCode}`, `POST /storage/remoteAccess` with the file part plus a `metadata` field `{streamId, path}` (that field makes the console push the file to the endpoint), then the job waits for `remoteAccessDownloadFinished.items[{errorCode, to}]`: all 0 → `completed` (delivered); 183 file exists, 2/3 bad path, 267 relative path, 313 BEST folder → failed. Without `destinationPath`, or when the finished frame never arrives, the job ends `stored_in_console`.

```yaml
services:
  edr-api:
    image: clnio/bdhelper:latest
    environment:
      DASHBOARD_REQUIRE_AUTH: "true"
      DASHBOARD_USER_GROUP: edr-users
      DASHBOARD_ADMIN_GROUP: edr-admins
    volumes:
      - edr-data:/app/data      # every database lands here (the image sets DATA_DIR=/app/data)
    networks:
      - traefik-public          # no "ports:" - only reachable through Traefik
    deploy:
      labels:
        - traefik.enable=true
        - traefik.http.routers.bdhelper-secured.rule=Host(`edr.example.com`)
        - traefik.http.routers.bdhelper-secured.entrypoints=websecure
        - traefik.http.routers.bdhelper-secured.tls=true
        - traefik.http.routers.bdhelper-secured.middlewares=sso-auth@swarm
        - traefik.http.services.bdhelper.loadbalancer.server.port=3000
```

`sso-auth@swarm` is the forward-auth middleware of your Authentik outpost (`authResponseHeaders=X-Authentik-Username,X-Authentik-Groups,X-Authentik-Email,X-Authentik-Name,X-Authentik-Uid`). The router covers the whole host, so `/api` and `/api-docs` (all three viewers) sit behind the same SSO login.

### Error log

Leave the service running for weeks, then collect what went wrong: every error is also kept in its own SQLite file (`ERROR_LOG_DB_PATH`), next to the console line it always gets.

- **What is recorded**: every HTTP error response (`source` `http`: method, route pattern, status, error text and code, user, duration; 5xx `error`, other 4xx `warn`, the expected 401 / 403 / 404 / 405 `info`, hidden unless asked for; not recorded at all, only the console line: answers that are an expected state, a dashboard API of a feature switched off answering 404 `disabled` and `GET /mcp` answered 405), every `console.warn` / `console.error` line (`console`), uncaught exceptions and unhandled rejections with their stack (`process`), failed queue attempts with job id, host, error class and outcome (`job`; waiting for an offline host is not an error), failed inventory runs and per-host failures (`inventory`), notification mails that could not be sent (`mail`), failed console logins (`login`: trigger, rejected, locked), and errors of the dashboard pages in the browser (`client`: `window.onerror`, unhandled rejections, failed API calls except the actions API's 404 `disabled` while MCP write actions are off; posted to `/dashboard/api/client-errors`). Browser reports are untrusted (any signed-in user can send one): at most `warn`, grouped harder, rate limited per user and for everyone (refused reports are counted as `shed`), and kept in their own quota (a tenth of `ERROR_LOG_MAX_GROUPS`, at most 200) that never pushes server-side errors out.
- **Grouping**: one row per fingerprint = source + kind + route + status + the message with ids, UUIDs, hashes, numbers, timestamps, IPs, host names, e-mail addresses, URLs and paths replaced by placeholders. Each row has a count, first and last seen, the first and last version (`version+gitsha`) and the newest `ERROR_LOG_MAX_SAMPLES` occurrences.
- **Bounded**: `ERROR_LOG_MAX_GROUPS` rows, one source at most half of them (resolved, then acknowledged, then lower-severity, then least recently seen go first), `ERROR_LOG_RETENTION_DAYS` by last seen. Writes are batched every 2 s in one transaction, never on the request path; a burst of more than 500 new distinct errors between two writes is counted as dropped.
- **Secrets**: messages, stacks and context pass the same redaction as the console (password, MFA seed, API key, session cookies, csrf token, secret-looking keys); the remote path of a download URL is always a fingerprint; with `JOB_LOG_PATHS=hash` every remote path (the job's own path and file name in any form, and any other Windows, UNC or Unix path in stored text) is a fingerprint too, with `full` (default) it is kept as the console prints it; the browser can not choose the user it reports for.
- **Triage**: acknowledge (known), resolve (fixed; reopens by itself with the version it came back in), delete, or purge all resolved.

Admins get an **Errors** card on the Status page (`/dashboard/status/errors`, one error open: `/dashboard/status/errors/<id>`) with the list, filters, the samples of a row, the state buttons and **Export JSON** / **CSV**. The API is the dashboard API (admin group, same-origin), not `/api/*`, because it holds user names and request paths:

```bash
# List the most frequent unresolved errors of the last week
curl -s -H 'Cookie: <your SSO session>' 'https://bdhelper.example/dashboard/api/errors?since=7d&state=open,acknowledged&sort=count'
# Collect everything (JSON: build, version range, totals, every group with its samples)
curl -s -H 'Cookie: <your SSO session>' -o bdhelper-errors.json 'https://bdhelper.example/dashboard/api/errors/export'
```

### Mail notifications

With `SMTP_SERVER` set (and `MAIL_ENABLED` unset or `true`), the requester (the `X-Authentik-Email` recorded at submit) gets one mail when a request becomes:

- **ready**: host, path, size, retrieval time, the link `${MAIL_BASE_URL}/dashboard/requests/<id>` (opens the request's details), the ZIP password hint (`password: infected`, from `DOWNLOAD_ARCHIVE_PASSWORD`) and the date the content is deleted (`STORAGE_RETENTION_DAYS`). The file itself is never attached.
- **failed** or **expired**: host, path and the reason.

Plain text plus a simple HTML part, no external assets; `MAIL_BCC` gets a copy. Sending runs in the background and never delays the status update. A send that fails is retried twice (5 s, then 20 s); after the third failure the request gets a `mail_failed` event. A successful send writes a `notified` event (detail `status`), and nothing is sent twice for the same request and status: after a restart, requests that finished in the last 24 h without a `notified` / `mail_failed` event are mailed then. A request without an email address is skipped with a log line. Logs carry the request id, never addresses.

**Test mail.** Admins get a **Mail** card at the bottom of the Status page: the effective settings (notifications on/off and why, relay host:port, authentication, STARTTLS, EHLO name, from, link base, bcc; never the user name or password) and configuration warnings. A test mail is sent with `POST /dashboard/api/mail/test` (admins, e.g. from the API docs; optional body `{"to": "..."}`, default: your `X-Authentik-Email`; one plain address). The answer shows the relay's reply (`250 ... queued as ...`) and the Message-ID, or the SMTP error with its code / step (`EDNS`, `ECONNREFUSED`, `MAIL FROM` 553, ...) and a hint (network not attached, port, sender domain refused, TLS, auth). It works whenever `SMTP_SERVER` is set, also with `MAIL_ENABLED=false`, so the relay can be checked before requesters are mailed. No `MAIL_BCC` copy; 5 test mails per admin per 10 minutes. Each test is logged to the console: `[mail] test mail by <user> to <address> via postfix:25 ...` then `accepted in 42 ms (250 2.0.0 Ok: queued as ...)` or `FAILED ... [EDNS/ENOTFOUND/CONN]: ... | hint: ...`.

API: `GET /dashboard/api/mail` (the same settings, last send `{at, ok, error}`, warnings), `POST /dashboard/api/mail/test` with optional `{ "to": "name@example.org" }` (200 accepted, 502 refused/unreachable with `error`, `code`, `command`, `responseCode`, `hint`; 400 `invalid_recipient` / `no_email`; 409 `mail_not_configured`; 429 `rate_limited`).

The SMTP variables follow a common convention (the same names, value formats and defaults are used by other tools), so an existing "SMTP / operator alerts" block pastes unchanged:

| Variable | Convention | bdhelper |
|---|---|---|
| `SMTP_SERVER` | relay host; unset = no mail | same |
| `SMTP_PORT` | whole number, default 25 | same |
| `SMTP_AUTHENTICATION` | `none` (default); anything else + user = auth, nodemailer picks the method | same |
| `SMTP_USER_NAME`, `SMTP_PASSWORD` | password may be a `/path` to a secret file | same |
| `SMTP_ENABLE_STARTTLS_AUTO` | `true`/`1`/`yes`/`on`, default true; false = never STARTTLS | same |
| `SMTP_DOMAIN` | EHLO name | same |
| `SMTP_TLS_INSECURE` | default false | same |
| `EMAIL_FROM_ADDRESS` | from address (default `<app>@localhost`) | same (default `BitDefender Helper tool <bdhelper@localhost>`) |
| `SMTP_*_TIMEOUT_MS` | 15000 / 15000 / 60000 | same |
| implicit TLS | port 465 | port 465, or `SMTP_SECURE` |
| on/off | | `MAIL_ENABLED` (unset = on with a relay); bdhelper mails each requester, there is no fixed alert recipient |
| | | `MAIL_BASE_URL`, `MAIL_BCC`, `MAIL_SUBJECT_PREFIX` (bdhelper only) |

A typical Swarm setup is a `postfix` relay stack: service `postfix` on an external `smtp-relay` overlay, port 25, no auth, no TLS, relaying to the organisation's mail gateway and accepting senders from its own domain only (for example `@example.com`). `deploy/swarm/bdhelper.yml` carries that block and the `smtp-relay` network.

## Daily SOC digest

With `DIGEST_ENABLED=true`, `DIGEST_RECIPIENTS` and `SMTP_SERVER` set, the SOC gets one mail every morning at `DIGEST_TIME` (wall clock in `DIGEST_TIMEZONE`, correct across the DST changes) covering the last 24 h:

- **new incidents** by severity (critical 90+, high 70+, medium 40+, low), status and type, with open / unassigned counts;
- **notable changes**: the counts against the 24 h before, hosts with 3+ incidents, open incidents nobody is assigned to, open high-severity incidents updated in the window;
- **top hosts** (dashboard host page and console page) and **top detections** (alert names);
- **still open, high severity**: open incidents with a score of 70+ of any age, most severe first, each linked to its console page (`CONSOLE_INCIDENT_URL`);
- the newest critical incidents, and a link to the Status page's Digest card (`MAIL_BASE_URL`).

The counting is the MCP tool `summarize_incidents`' own (`src/services/incident-summary.ts`), over the same console scan as `list_incidents` (pages of 100, at most 1,000 incidents per scan; past that the counts are marked as lower bounds). Endpoint incidents only unless `DIGEST_INCLUDE_ORGANIZATION_INCIDENTS` (default: `MCP_INCLUDE_ORGANIZATION_INCIDENTS`) is true. Plain text plus a simple HTML part in the notification mails' style; it goes to `DIGEST_RECIPIENTS` only (never `MAIL_BCC`), and logs count recipients, never name them.

**How it runs.** The digest is a lane on the shared scheduler (kicked on every 15 s tick of the hostname index after the first valid console session; it never logs in itself) and keeps its state in its own SQLite file (`DIGEST_DB_PATH`). The web side reads only that file. While the shared scheduler does not tick it (the boot login failed, or the index is off) the lane kicks itself once a minute, so the day is still recorded and the "unavailable" notice still goes out.

- **Once per day, also with restarts or several replicas**: the digest day (in `DIGEST_TIMEZONE`) is claimed with one atomic database write before anything is read or sent; the row becomes `sending` right before the relay gets the mail and `sent` after. Delivery is at most once: a process that dies while sending, or a connection that drops while the message is in transit (the relay may have accepted it), leaves the day `interrupted` and it is never sent again. Only failures that certainly delivered nothing (the relay answered with an error code, or the connection, TLS, login or envelope failed) are retried. A process that dies before sending leaves a claim that expires after 15 minutes and is retried. A window that crosses midnight (a late `DIGEST_TIME`) is honoured for the previous day; a digest that is only ready after the window has ended is not sent. If the relay refuses some recipients, the others are not mailed again (the count and the refusal are recorded and logged).
- **Down at the time**: on the next tick after a start the digest is sent late, but only within `DIGEST_CATCH_UP_HOURS` (default 6) of `DIGEST_TIME`; after that the day is recorded as skipped (and logged).
- **Console unreachable or logged out**: no digest is built from a failed read (an answer without data counts as a failure, never as "no incidents"). It is retried every `DIGEST_RETRY_MIN` up to `DIGEST_MAX_ATTEMPTS` inside the window; after the last try a short "SOC digest <day>: unavailable" mail with the reason and no counts goes out (`DIGEST_ON_FAILURE=notice`, the default) or nothing (`skip`). A refused send is retried the same way, then given up. Every failure is a `[digest]` console line (warning per try, error when the day is lost) and an entry in the error log.
- `DIGEST_SKIP_WEEKENDS=true`: no digest on Saturday and Sunday.

**Status page.** Admins get a **Daily digest** card under the Mail card: the settings (recipients are counted, not listed), warnings, whether the lane ticks, the next due time, today's and the last days' outcome. **Preview** builds the digest of the last 24 h and shows it (the HTML in a sandboxed frame, and the plain text) without sending; **Send now** mails it to `DIGEST_RECIPIENTS` at once (after a confirmation; it does not replace the scheduled one). Both are POSTs that store a request the lane runs at its next tick (about 15 s, later while an index sweep runs; a request no lane ran within 10 minutes fails instead of running late); the card polls it. `/dashboard/status/digest` opens the card with the latest preview. One request at a time; 10 previews per admin per 10 minutes, 3 sends per admin per hour.

API (admins): `GET /dashboard/api/digest`, `POST /dashboard/api/digest/run` `{ "mode": "preview" | "send" }` (202 `{ request }`; 409 `busy` / `no_recipients` / `mail_not_configured`; 429 `rate_limited`), `GET /dashboard/api/digest/requests/<id>` and `/requests/<id>/preview.html`.

## MCP (OAuth)

An optional [Model Context Protocol](https://modelcontextprotocol.io) server, so analysts can ask a chat client such as LibreChat (directly or through LiteLLM) about incidents, hosts, quarantined files and custom detection rules instead of clicking through the console. Each person connects once with their own account in a sign-in pop-up (a dedicated Authentik OAuth2/OpenID provider); every call then runs as that person, must pass the dashboard user group (and `MCP_USER_GROUP` when set; members of `DASHBOARD_ADMIN_GROUP` always pass), and every tool call is written to the audit log under their name. The tools read; the exceptions are off by default: Live Search (`run_live_query`, `MCP_LIVE_SEARCH_ENABLED`) runs a read-only SQL query on named endpoints, and the write-back and response-action tools (`MCP_WRITE_ACTIONS_ENABLED`, `MCP_RESPONSE_ACTIONS_ENABLED`) only store a proposal that a person approves on the dashboard before anything is sent to the console. Retrieving files or samples and editing tags stay with a person in the dashboard or the console. Off until `MCP_ENABLED=true`; setup of Authentik step by step (scope mapping, provider, application, group binding, token check), LibreChat, LiteLLM and the Traefik router, a quick check of `/mcp` (404 / 503 / 405 / 401) and a troubleshooting table by `[mcp]` log reason: [docs/mcp.md](docs/mcp.md).

**Token lifetime behind LiteLLM**: with `auth_type: oauth_delegate` LiteLLM turns bdhelper's 401 on a tool call into an HTTP 200 tool error, so the failed call does not make LibreChat refresh the access token and tool calls fail a few minutes after connecting (`[mcp] 401 expired …` in bdhelper's log, 200 in LiteLLM's; a reconnect fixes it for one token lifetime). Workaround: a longer *Access token validity* on the Authentik provider (e.g. `hours=8`); fix: LibreChat connects to `https://bdhelper.example.test/mcp` directly, so the 401 reaches it and it can refresh (not yet verified end to end). Details, diagnosis and the upcoming LiteLLM change: [Token lifetime and refresh](docs/mcp.md#token-lifetime-and-refresh). After deploying renamed tools (`search_incidents` → `list_incidents`, `search_hosts` → `list_hosts`), each user reconnects the server so the client reads the new tool list.

### Tools

The tool set is built around incident investigation and kept small for mid-size open models that see many MCP servers at once: `list_*` tools return filtered lists (every filter optional), `get_*` tools return one item by id or name, `investigate_incident` bundles a first look at one incident. Descriptions are one or two sentences; the long guidance lives in `get_documentation`. 26 tools exist: 20 are always registered, the three Live Search tools only with `MCP_LIVE_SEARCH_ENABLED=true`, `propose_incident_note` and `propose_incident_update` only with `MCP_WRITE_ACTIONS_ENABLED=true`, and `propose_response_action` only when `MCP_RESPONSE_ACTIONS_ENABLED=true` as well. Rows use the same field names in every tool: `number`, `status`, `severity`, `host`, `created`, `updated`. Every tool is open to every user who passes the token and group checks (`propose_response_action`: administrators only). *Live console read* means the tool asks the console at call time (`console_unavailable` while the service holds no console session; a tool never logs in itself); *local* means the service's own databases, filled by the background lanes.

| Tool | What it answers | Key arguments | Data |
|---|---|---|---|
| `list_incidents` | Incidents across the whole console, newest first; every filter optional | `status` (`open` = every not-closed status, the default; `closed`; `any`; also `new`, `investigating`, `false_positive`; comma list), `host` (name, FQDN, IP or endpoint id, resolved in the inventory; `hostname` is an alias), `last_hours` / `last_days` / `since` / `until`, `severity` (minimum: `low`, `medium`, `high`, `critical`, any letter case; synonyms `crit`, `hi`, `med`, `info`), `search` (text in alert names), `type` (`edr` / `endpoint`, `xdr` / `organization`, `all` / `any`; unset = endpoint only unless `MCP_INCLUDE_ORGANIZATION_INCIDENTS=true`, all with `host`), `sort` (`newest` default, `severity` = most severe first, `updated`), `unassigned`, `page`, `limit` (1-50) | Live console read (a time window, severity filter or `sort` other than newest scans at most the first 500 incidents the console returns, sorts them here and says how far it read: the console has no sort option) |
| `summarize_incidents` | Overview of a period ("how was this week?"): counts by status, severity band and type (endpoint / organization), top hosts and alert names, the newest critical incidents with their console links, and the follow-up calls | `last_hours` / `last_days` / `since` / `until` (default the last 7 days), `status` (default `any`), `severity`, `type` (same default as `list_incidents`), `top` (1-10) | Live console read (the same request as `list_incidents`, at most 1,000 incidents; `scan.scan_complete: false` = the counts are lower bounds) |
| `investigate_incident` | The first call for one incident: summary (status, severity, host, alert names, MITRE tags), the analysts' notes (count and the newest 3), per affected host its facts (online, last seen, last user, policy, tags, usual online hours), its other incidents and quarantined files of the last 30 days (counts and up to 5 rows), the custom detection rules linked to the incident, and the exact follow-up calls | `incident` (number or 24-hex id) | Live console read for the incident, its notes and the related incidents; host facts, quarantine and rule links local. Each part degrades on its own: without a console session those parts say `console_unavailable` and the rest is still returned; a part still running near the tool time limit answers `timeout`. Kept under about 25 KB |
| `get_incident` | One incident's raw console detail: the alerts, the process tree (command lines, hashes, paths, users, network indicators), the response actions already taken and the analysts' notes (read-only) | `incident`, `section` (`all`, `summary`, `alerts`, `nodes`, `actions`, `notes`) with `offset` / `limit` to page one section | Live console read |
| `find_incidents_by_indicator` | "Is this IOC anywhere?": incidents that involve an IP, domain, URL, MD5 / SHA-256, file name, path, process name, user or host, plus the inventory host of an IP or name, the hosts a user is logged on to and quarantined files with the same name or path | `indicator` (kind detected, defanged forms accepted), `kind`, `status` (default `any`), `last_hours` / `last_days` / `since` / `until`, `type` (as `list_incidents`), `offset`, `limit` (1-50) | Live console read (the console's entity filter, as captured, and the Incidents grid's field searches, from the console's scripts and not yet confirmed live; each search reads at most 300 incidents); inventory and quarantine local. Kept under about 25 KB. [Details](docs/mcp.md#indicator-search) |
| `check_blocklist` | "Is this hash / path / IP already blocked?" against the console's Blocklist (hash, path and connection rules); without an indicator, the rules | `indicator` (MD5 / SHA-256, file name, path, IP), `kind`; list: `type`, `offset`, `limit` (1-50) | Live console read (`BlockedFiles.readRecords {page, limit: 20}`, at most 500 rules, matched and sorted locally; request and hash rules verified live, path and connection rules not yet seen on the wire). [Details](docs/mcp.md#blocklist-check) |
| `search_events` | "Did X happen?" over the console's stored EDR / XDR events (Incidents > Search): process starts, files, network, registry, alerts | `query` (the console's query language, e.g. `process.name: powershell.exe AND process.command_line: *-enc*`), `host`, `last_hours` (1-72, default 24) / `since` / `until`, `page`, `limit` (1-50) | Live console read (`EdrStandardEvents.readRecords`); read-only, nothing runs on endpoints; raw events are kept 3 days |
| `get_host_timeline` | What happened on ONE host around an incident or a time: its stored events, oldest first, one line each | `incident` (centre = its creation time, host = its endpoint) or `host` + `at`, `window_minutes` (default 60 each side, at most 360), `filter` (extra query ANDed in), `detail` (`compact` / `full`), `page`, `limit` (1-200) | Live console read (`EdrStandardEvents.readRecords`, as `search_events`); read-only; raw events are kept 3 days |
| `list_live_queries` | (Live Search only) The console's built-in Live Search queries | `query`, `os`, `featured`, `id` | Console read, cached one hour |
| `run_live_query` | (Live Search only, **acts on endpoints**, off by default) One read-only SQL statement run on 1-5 named endpoints, with status and rows | `sql` or `query_id`, `hosts`, `wait_seconds`, `reason` | Starts a Live Search run in the console; audited before it is sent |
| `get_live_query_results` | (Live Search only) Status and rows of a run the caller started (admins: any MCP run; others `not_found`) | `smart_view_id`, `query_execution_id` (optional, checked), `page`, `wait_seconds` | Console read |
| `list_hosts` | Hosts by part of a name, FQDN, IP or logged-in user, by tag or by group, with online state, tag names and presence pattern; `total` counts every match | `query`, `tag` (exact tag name or id), `group` (start of the group name), `state` (`online`, `offline`, `unknown`), `page`, `limit` (1-50) | Local host inventory |
| `list_tags` | The tag catalogue (Custom / Automatic) with host counts (total, online, offline), most used first, catalogue age and a dashboard link per tag (host list filtered by it) | `query` (part of the name), `type` (`custom`, `automatic`), `page`, `limit` (1-100) | Local tag catalogue and inventory (read only) |
| `get_host` | Everything known about one host: OS, group, users, policy (where it comes from), protection modules on the host (EDR sensor, ATC, Sandbox Analyzer, firewall, ... on / off), agent, tags, online / last seen, usual online hours, dashboard link, open-incident count with up to 3 of them, count of files quarantined in the last 30 days, console activity on the host over the last 7 days | `host` (name, FQDN, IP, endpoint id or protected entity id) | Local inventory and quarantine list; the open-incident count is a live console read when a console session exists |
| `get_policy` | What a policy says: owner, dates, inheritors, modules on / off / unknown (EDR sensor, sandbox, firewall, device control, Live Search, ...) and its console link; without arguments the list of policies | `host` (its active policy) or `policy` (24-hex id, console link or name); list: `offset`, `limit` (1-50) | Live console read (`PolicyTemplates.getPolicy`; `PolicyTemplates.readRecords` for names and the list, at most 200 policies, cached 10 minutes). [Details](docs/mcp.md#policies) |
| `list_activity` | What the console's own users did: console logins, changes, actions on a host, remote-shell sessions (who, when, from which IP, as which account on the host), with data freshness. Not operating-system logons | `host` / `hostname`, `user` (console user), `event` (login, failed_login, new_device, change, remote_shell), `kind` (events, sessions, all), `last_hours` / `last_days` / `since` / `until` (default the last 7 days), `page` / `offset`, `limit` (1-50) | Local console activity (activity.db) |
| `list_tasks` | The console's Tasks (Network > Tasks): did an isolate / kill process run, what is pending: name, type (`type <n>` for codes not captured), status with progress ("Pending (0/1)"), start time (console time), owner, failed flag, the bdhelper action it likely came from (matched by time); with `task`: its target hosts, each with its own status and error | `task` (24-hex id), `days` (default 7, max 31), `status` (`pending`, `in_progress`, `finished`), `type`, `owner`, `offset`, `limit` (1-50) | Live console read (`Tasks.readRecords`, at most 500 tasks; `Tasks.readSubTasks` for one task; cached 20 s; shared with the dashboard's Console tasks page). [Details](docs/mcp.md#console-tasks) |
| `list_quarantine` | Quarantined files, with host, path, threats and retrieval state | `host`, `text` (part of a file name, path, threat or host), `threat` (exact name), `status`, `last_days` / `since` / `until` (YYYY-MM-DD; default the last 30 days), `page`, `limit` (1-50) | Local quarantine list |
| `list_detection_rules` | The console's custom detection rules with open / total incidents of the window and when each last fired | `fired_last_days` (rules that fired in the last N days, most recent first), `has_incidents` (rules with incidents in the 30-day window, most first), `query` (text in name, description, criteria, YARA text, owner or tags), `status` (`enabled`, `disabled`), `type` (`basic`, `yara`, `advanced`), `page`, `limit` (1-50) | Local rules database |
| `get_detection_rule` | One rule: its conditions (criteria, EDR query, YARA source, advanced query), automatic actions and the incidents linked to it (status, severity, host, last alert, how the link was made) | `id` (24 hex) or `name` (exact, case-insensitive), `incidents_offset`, `limit` (1-100) | Local rules database |
| `list_risks` | Risk management: findings / misconfigurations, risky resources (hosts), account risks, accounts, vulnerabilities, highest risk score first; one finding's detail and a capped sample of its affected hosts (account names for an account risk); one host's risk score and findings | `kind` (`finding`, `resource`, `account_risk`, `account`, `vulnerability`), `min_score`, `max_score`, `finding` (indicatorId or name), `hosts_limit`, `host` (name, FQDN, IP or endpoint id), `page`, `limit` (1-50; findings at most 25) | Live console read |
| `get_status` | Whether the service works: console session, remote shell, queue, storage, background lanes, version; the tool to call on `console_unavailable` | none | The service's own state |
| `get_documentation` | Field meanings, how to chain the tools, limits, error codes, what needs the dashboard | `topic` (optional, one of the topics below) | Built in |
| `propose_incident_note` | (Write actions only) Proposes an analyst note on one incident; writes nothing, returns a `confirmUrl` | `incident`, `text`, `reason` | Stored as a proposal; a person approves on the dashboard, then one console write |
| `propose_incident_update` | (Write actions only) Proposes a status and/or assignee change of one incident; writes nothing | `incident`, `status` and/or `assignee`, `reason` | As above (one proposal per change) |
| `propose_response_action` | (Response actions only, administrators) Proposes ONE kill / quarantine / blocklist / isolate / remove isolation on ONE host | `action`, `incident`, `node` / `pid` / `process` / `sha256` / `host`, `reason` | As above; the approving administrator types the host name |

Lists carry `total` and `truncated`; the paged ones (`list_incidents`, `list_hosts`, `list_tags`, `list_activity`, `list_quarantine`, `list_detection_rules`) also give the call for the next page (`next`). `investigate_incident`, `get_incident` and `get_detection_rule` keep their answers under about 25 KB: a cut section carries `next_offset` and `budget.howToGetMore`. Host, quarantine and rule rows carry the matching dashboard link. Error messages name the call to make next (`host_not_found` → `list_hosts`, `console_unavailable` → `get_status`, an unknown incident → `list_incidents`).

- **Resources**: the documentation topics as `bdhelper://docs/<topic>` (Markdown), for clients that read resources instead of calling `get_documentation`. Topics (17): `overview`, `investigation`, `tools`, `incidents`, `hunting`, `detection_rules`, `risk`, `hosts`, `policies`, `presence`, `activity`, `tasks`, `file_requests`, `quarantine`, `tags`, `status`, `glossary`.
- **Skill over MCP**: the SKILLS.md briefing as the Agent Skill `skill://bdhelper-mcp/SKILL.md` (+ `REFERENCE.md`), through the MCP Skills extension (`io.modelcontextprotocol/skills`). A client that supports the extension (Claude Code documents it, in beta; check your client) loads it without a download and asks again for approval when its content changes, i.e. after each release; the server's `instructions` name the URI for the others. Same gates as the tools. The dashboard downloads stay. See [docs/mcp-skills.md](docs/mcp-skills.md#over-the-mcp-connection-skills-extension).
- **Prompt** `investigate_incident { incident }` (prompts and tools are separate namespaces, so it shares the tool's name): call the `investigate_incident` tool, follow its `next` calls (alerts, process tree, response actions, hosts, rules) and widen the scope when needed (the same detection on other hosts, the same file in quarantine elsewhere), then report what happened, scope, evidence, actions already taken, open questions and next steps.
- **Workflow prompts** `triage_incident { incident }`, `hunt_indicator { indicator, last_days }`, `daily_review { last_hours }`: numbered steps with the bdhelper tools registered on this server, plus a threat-intel lookup (e.g. MISP) and a log search (e.g. Splunk) that the model runs only if the chat client has such a tool (bdhelper never calls them); verdict, evidence table with links, not checked, next steps. Names of the other servers: `MCP_COMPANION_MISP_SERVER`, `MCP_COMPANION_SPLUNK_SERVER`, `MCP_PROMPT_COMPANION_HINTS` ([docs/mcp.md](docs/mcp.md#prompts)).
- **Usage page**: the Status page's *MCP usage* card (`/dashboard/status/mcp/usage`) shows which tools the model calls, per user (admins) and over time, failure rate and top error codes per tool (including calls refused by the schema, `invalid_arguments`, and made-up tool names, `unknown_tool`), p50 / p95 latency, recent failed calls with a truncated, redacted argument preview, and tools never used: where a tool description confuses the model. See [docs/mcp.md](docs/mcp.md).
- **Write actions (off by default, `MCP_WRITE_ACTIONS_ENABLED`)**: `propose_incident_note { incident, text, reason }` stores a *proposal* and answers `written: false` with a `confirmUrl` (`/dashboard/actions/<id>`). That page shows exactly what approval sends (incident and console link, the full note, the `EdrNotes` / `XdrNotes.createNote` request) and has Approve / Reject buttons (POSTs; opening the link changes nothing). Only the proposer (same Authentik account) or a dashboard admin can approve; it expires after `MCP_WRITE_ACTIONS_TTL_MIN`; approval sends the request once, never retried, audited with proposer and approver. The note gets a first line `[via bdhelper MCP, approved by <user>]`. `propose_incident_update { incident, status | assignee, reason }` proposes a status (`open`, `investigating`, `closed`, `false_positive`) and/or assignee change the same way (one proposal per change; the reason becomes the console note of the change). No MCP tool can approve. See [docs/mcp.md](docs/mcp.md#write-actions).
- **Response actions (off by default, `MCP_RESPONSE_ACTIONS_ENABLED` on top of write actions)**: `propose_response_action { action, incident, node, reason }` for administrators: ONE isolate / remove isolation / kill / quarantine / blocklist on ONE host of an endpoint incident, host, path and hashes taken from the console's incident node; the confirmation page says the effect in plain words and the approving administrator types the host name. All five are enabled in this build, each built only from console requests and answers captured on the wire; after approval the console runs the action as a task when the host is online (it can stay Pending). Details, the never-isolate list and what was captured: [docs/mcp.md](docs/mcp.md#response-actions).
- **Chatbot briefing (SKILLS.md)**: a document to paste into the chat client's system prompt (ground rules, reply contracts, the investigation workflow, pitfalls, answer style, a tool chooser, then a tool reference generated from the running server), shown on the Status page (*MCP briefing* card, `/dashboard/status/mcp`: show, copy, download) and served at `/dashboard/api/mcp/skills.md`. Downloads: Markdown, a system-prompt `.txt`, an Agent Skill (`.zip` / `.skill`) and a LibreChat `mcpServers` block with the OAuth settings and the briefing as `serverInstructions`: [docs/mcp-skills.md](docs/mcp-skills.md).
- **Tool-choice evals**: `npm run eval:mcp` sends ~30 typical SOC questions (`evals/mcp/cases.yaml`) with the real tool list to an OpenAI-compatible endpoint (LiteLLM; `EVAL_OPENAI_BASE_URL`, `EVAL_OPENAI_API_KEY`, `EVAL_MODEL`) and scores only the model's first tool call(s); no tool is executed and the console is never reached. Exits 1 below the pass threshold. A jest test checks the cases against the current tool names and arguments: [docs/mcp-evals.md](docs/mcp-evals.md).

### Example questions

| Question | Tools the client calls |
|---|---|
| How was this week? | `summarize_incidents` (then the `list_incidents { last_days: 7, status: "any", sort: "severity" }` it suggests) |
| The most severe open incidents? | `list_incidents { sort: "severity" }` |
| List incidents of the last 24 h. | `list_incidents { last_hours: 24 }` (open ones; `status: "any"` adds closed ones) |
| What open incidents does WS-0042 have? | `list_incidents { host: "WS-0042" }` |
| Investigate incident 1873. | `investigate_incident { incident: "1873" }`, then the calls in its `next` list, e.g. `get_incident { incident: "1873", section: "nodes" }` |
| Which custom rules fired this week? | `list_detection_rules { fired_last_days: 7 }`, then `get_detection_rule { id }` for each rule's incidents and hosts |
| Is `invoice.pdf.exe` in quarantine anywhere? | `list_quarantine { text: "invoice.pdf.exe" }` (the last 30 days; `last_days` for a longer window) |
| How many online hosts carry the tag Finance? | `list_hosts { tag: "Finance", state: "online", limit: 1 }` (`total`); `list_tags` lists the tags with their counts |
| Who opened a remote shell on WS-0042 last week? | `list_activity { host: "WS-0042", event: "remote_shell", last_days: 7 }` |
| Which incidents involve 198.51.100.7? | `find_incidents_by_indicator { indicator: "198.51.100.7" }` (every status; also the inventory host with that IP) |
| Who uses LT-0107 and when is it usually online? | `get_host { host: "LT-0107" }` (users, presence pattern, next likely online time) |

An illustrative exchange (the client decides which tools to call; invented data):

```text
Q: Any high-severity incidents on WS-0042 in the last two days? Investigate the worst one.
   -> list_incidents { host: "WS-0042", status: "any", last_hours: 48, severity: "high" }
   <- 1 row: incident 1873, investigating, severity high, alert "Suspicious PowerShell download"
   -> investigate_incident { incident: "1873" }
   <- WS-0042 online, last user alice, policy "Default policy"; 1 other incident and 2 quarantined files in 30 days; no custom rule
   -> get_incident { incident: "1873", section: "nodes" }
   <- process tree: powershell.exe started by winword.exe, download from a remote host
A: One: incident 1873 (severity high, investigating). Word started PowerShell, which downloaded ...
```
### Endpoint and security

| Path | Method | What |
|---|---|---|
| `/mcp` | POST | MCP Streamable HTTP, stateless: 2026-07-28 clients and the 2025 `initialize` handshake. `Authorization: Bearer <access token>` required (401 with `WWW-Authenticate: Bearer resource_metadata="…", scope="bdhelper-mcp"`). Other methods 405 |
| `/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-protected-resource` | GET | RFC 9728 metadata: `resource`, `authorization_servers` (`MCP_ISSUER`), `scopes_supported`, `bearer_methods_supported`, `resource_name` |

- **Token check**: a JWT access token of the provider, RS256/ES256 (`MCP_ALLOWED_ALGS`), key by `kid` from `MCP_JWKS_URL` (cached), exact `iss` (`MCP_ISSUER`), `aud` = `MCP_AUDIENCE`, `exp` / `nbf` with `MCP_CLOCK_SKEW_SEC`, access-token shape (`scope` and `azp` required, so a plain ID token is refused), scope `MCP_REQUIRED_SCOPE` (else 403 `insufficient_scope`), then the groups (`DASHBOARD_USER_GROUP` and `MCP_USER_GROUP`; admins always pass). Every refusal prints one `[mcp] <status> <reason>` line (never the token) and is recorded in the error log.
- **No forward auth on these paths**: Traefik routes them without the Authentik middleware, so bdhelper removes `X-Authentik-*` headers and never takes an identity from them; LiteLLM's `x-litellm-api-key` is removed and never logged. The Host must be the host of `MCP_RESOURCE_URL` or in `MCP_ALLOWED_HOSTS`; a browser `Origin` must be in `MCP_ALLOWED_ORIGINS`; `MCP_RATE_LIMIT_PER_MIN` per user.
- **Audit**: each tool call (not a resource read or a prompt fetch) is one `[mcp]` access line and an audit event *MCP tool call* (tool, outcome, error code, duration, a digest and the names of the arguments; failed and refused calls also a truncated, redacted argument preview, kept `MCP_USAGE_RETENTION_DAYS`). Calls the SDK refuses before the tool runs (unknown tool, invalid arguments) are audited too. The write never delays or fails a call.

## Examples

```bash
B=http://localhost:3000

# Incidents assigned to me, newest first
curl "$B/api/incidents?status=open&type=edr&assignee=me&per_page=50"
curl "$B/api/incidents/1873/alerts"

# Device by hostname, then a command (ALLOW_EXEC=true)
curl "$B/api/devices/HOST-0001"
curl -X POST "$B/api/devices/HOST-0001/exec" -H 'Content-Type: application/json' -d '{"command":"whoami"}'

# Download a file now, or queue it for an offline laptop
curl -X POST "$B/api/devices/HOST-0001/download" -H 'Content-Type: application/json' -d '{"path":"C:\\temp\\a.log"}' -o a.zip
curl -X POST "$B/api/queue/files" -H 'Content-Type: application/json' \
  -d '{"deviceId":"HOST-0001","filePath":"C:\\Users\\jdoe\\Downloads\\suspicious.exe","requestedBy":"soar"}'
curl "$B/api/queue/files/<jobId>?include=content"

# Quarantine: find, retrieve (202), poll until actionStatus 7, download
curl "$B/api/quarantine?filePath=sorry.png"
curl -X POST "$B/api/quarantine/retrieve" -H 'Content-Type: application/json' -d '{"recordIds":["<recordId>"],"archiveName":"evidence"}'
curl "$B/api/quarantine/<recordId>"
curl -o evidence.zip "$B/api/quarantine/download/<fileId>?name=evidence.zip"
```

## Troubleshooting

- **Operator CLI** in the image, read-only: `docker exec <container> node dist/cli/index.js doctor` (every check with its fix), `store`, `queue list`, `hosts`, `errors --follow`, `console status`, `token explain -`, `mcp list`, `report` (paste-safe) and more; `help` lists them grouped, every command takes `--json`. Local commands read the environment and the databases (opened read-only); live ones go through the running server over loopback and never log into the console themselves. See [docs/cli.md](docs/cli.md).
- **`/api/diagnose`** replays the browser's requests against your console and reports pass/fail per stage with the redacted request and response. Set `ALLOW_DIAGNOSE=true` and `DIAGNOSE_TOKEN`, then `curl -H "X-Diagnose-Token: $DIAGNOSE_TOKEN" $B/api/diagnose`. See [DIAGNOSE.md](DIAGNOSE.md).
- **HAR-level logs** for airgapped networks: `LOG_LEVEL=debug` plus the `DEBUG_*` flags above. Secrets stay redacted.

## License

MIT; see [LICENSE](LICENSE). Trademarks and the conditions of use: see [Disclaimer and trademarks](#disclaimer-and-trademarks).
