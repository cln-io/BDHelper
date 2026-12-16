# Screenshots

Every screen of the dashboard, taken from the local UI harness (`scripts/dashboard-harness.ts`) with invented data only: host names, users, addresses and domains are fake (`example.com`, `example.invalid`, documentation IP ranges). 1440×900 viewport, default "gravityzone" theme unless the name says otherwise.

To retake them: `HARNESS_PORT=4127 HARNESS_DOCS=1 HARNESS_NETWORK=fake HARNESS_MAIL=1 npx tsx scripts/dashboard-harness.ts` (add `DASHBOARD_THEME=brick` for the brick theme, `HARNESS_ROLE=user` for a non-admin user). The harness never contacts the console.

## File requests

| | |
|---|---|
| ![Requests dashboard](requests-dashboard.png) | **Requests dashboard**: request form on the left, your requests on the right with live status, host presence hints and one-click Download. |
| ![Filled request form](request-form-filled.png) | **New request**: host picked from the hostname index, file path and a reason (ticket / case id). |
| ![Request submitted, retrieving](request-submitted-progress.png) | **Submitted**: the stepper follows the request through Queued → Waiting for host → Retrieving → Ready. |
| ![Request detail](request-detail-ready.png) | **Request detail dock**: password-protected ZIP download (password `infected`), metadata, the host's weekly presence pattern and the full timeline. |
| ![Audit log](audit-log.png) | **Audit log** (admins): every create, status change and view, by whom and when. |
| ![Non-admin user](role-user-dashboard.png) | **Non-admin user**: only their own requests; no Audit tab or All view. |

## Hosts

| | |
|---|---|
| ![Hosts, filtered and sorted](hosts-filtered-sorted.png) | **Hosts**: the hostname index with per-column filters (OS, group, last seen, tags, agent…) and sorting; filters show as removable chips and live in the URL. |
| ![Host detail](host-detail.png) | **Host detail**: online state, presence pattern with the next likely online time, tags, users, group, ids and the raw console records. |
| ![Bulk mode](hosts-bulk-mode.png) | **Bulk mode**: tick hosts from any filtered view, then edit their tags or paste a host list. |

## Tags

| | |
|---|---|
| ![Tags catalogue](tags-catalogue.png) | **Tags**: the console's tag catalogue with host counts, online share, untagged hosts and tags no host carries. |
| ![Bulk tag editor](tags-bulk-editor.png) | **Bulk tag editor**: add and remove custom tags on the selected hosts (automatic tags are read-only). |
| ![Bulk tag preview](tags-bulk-preview.png) | **Preview**: per-host before → after, the policy warning, and a typed confirmation before anything is written. |
| ![Tag operation in progress](tag-operation-in-progress.png) | **Operation in progress**: the first host is written alone and read back before the rest; per-host results stream in. |
| ![Tag operation done](tag-operation-done.png) | **Operation done**: expected vs observed tags per host, CSV report and Revert. |
| ![Paste a host list](tags-host-list-results.png) | **Paste a host list**: names, FQDNs or IPs from a ticket or spreadsheet, matched against the index (matched / ambiguous / not found) before the editor opens. |

## Quarantine

| | |
|---|---|
| ![Quarantine list](quarantine-list.png) | **Quarantine**: every file the console quarantined in the last 30 days, searchable by file, host, IP or threat. |
| ![Quarantine retrieving](quarantine-retrieving.png) | **Retrieve**: one click asks the console to pull the file into a password-protected archive. |
| ![Quarantine detail](quarantine-detail.png) | **Quarantine detail**: archive ready to download, threat, detection module and the retrieval history. |

## Custom detection rules

| | |
|---|---|
| ![Rules list](rules-list.png) | **Rules**: the console's custom detection rules with type, severity, state, open and total incidents of the last 30 days and the last hit; here only rules with incidents, most incidents first. |
| ![Rule detail](rule-detail-incidents.png) | **Rule detail**: the rule's fields, its conditions and EDR query, automatic actions, and the incidents it raised with host links and how each was linked. |

## Console activity

| | |
|---|---|
| ![Console activity](console-activity.png) | **Console activity**: the GravityZone console's own user-activity log, with summary cards (logins, failed logins, new devices, remote shell, changes). |
| ![Console activity event](console-activity-event-detail.png) | **Event detail**: who changed what, with the changed fields and the raw record. |
| ![Remote shell sessions](remote-shell-sessions.png) | **Remote shell sessions**: every session with duration, file transfers and session-log state. |
| ![Remote shell transcript](remote-shell-transcript.png) | **Session transcript**: the stored session log rendered as text (markup is shown, never executed), downloadable as ZIP. |

## Status

| | |
|---|---|
| ![Status overview](status-overview.png) | **Status**: console session, remote shell, queue worker, storage, inventory, quarantine and activity lanes, mail and server at a glance. |
| ![Status full page](status-full-page.png) | **Status, full page**: queue bar, requests in progress, recently finished, verification report, firewall check, mail and error log. |
| ![Verification report](status-verification-report.png) | **Verification report** (`/dashboard/status/verify`): a post-deploy checklist that holds no user names, addresses or paths. |
| ![Firewall check](status-firewall-check.png) | **Firewall check**: DNS, TCP, TLS and HTTP reachability of the console, SSO, websocket, Public API and proxy, with a hint for each blocked destination. |
| ![Error log](status-error-log.png) | **Error log**: grouped errors with counts, versions, acknowledge / resolve, and the recent samples of a group. |

## API docs

| | |
|---|---|
| ![Scalar](api-docs-scalar.png) | **Scalar** (`/api-docs/scalar`): the OpenAPI spec with request examples. |
| ![Swagger UI](api-docs-swagger.png) | **Swagger UI** (`/api-docs/swagger`). |
| ![Redoc](api-docs-redoc.png) | **Redoc** (`/api-docs/redoc`). |

## Themes

| | |
|---|---|
| ![Dark mode](dark-mode-dashboard.png) | **Dark mode**: the navbar toggle cycles auto / light / dark. |
| ![Brick theme dashboard](brick-theme-dashboard.png) | **Brick theme** (`DASHBOARD_THEME=brick`): the requests dashboard. |
| ![Brick theme hosts](brick-theme-hosts.png) | **Brick theme**: Hosts filtered to Linux, newest sync first. |
| ![Brick theme status](brick-theme-status.png) | **Brick theme**: Status. |
