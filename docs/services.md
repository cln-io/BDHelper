# Service layer

The dashboard routes and the MCP tools apply the same rules through one service layer in `src/services/`.
Every function takes `(actor, input)` and does, in this order: role check, kill switches and gates, rate
limits, validation and caps, the store / console calls, and the audit write.

`registerDashboard` creates one instance of each service and exposes them as `DashboardHandle.services`
(`src/services/index.ts`: `DashboardServices`). Use those instances, not new ones: the rate limiters and the
quarantine read cache live inside them, so a user's dashboard and MCP calls count against the same budget.

## Actor

```ts
type Actor =
  | { user: DashboardUser; via: 'dashboard' | 'mcp'; ip?: string }
  | { user: null; via: 'dashboard'; ip?: string };   // direct dashboard access (no proxy)
```

- `mcpActor(user)` for MCP calls (always a real user); `dashboardActor(req, res)` for routes.
- Roles use the dashboard's own rules (`src/dashboard/authentik.ts`):
  - **user**: member of `DASHBOARD_USER_GROUP` (or of the admin group; any user when the variable is empty).
  - **admin**: member of `DASHBOARD_ADMIN_GROUP`.
  - `user: null` (direct access, only possible while `DASHBOARD_REQUIRE_AUTH` is not `true`) counts as admin.
    This legacy rule is dashboard-only: an MCP actor always has a user.
- Audit actor name: the username (`anonymous` for direct access). Every audit event a service writes carries
  `via` in its `detail` (`dashboard` or `mcp`); event types and request ids are unchanged. The UI hides
  `via: 'dashboard'` and shows "via MCP" for MCP events; the console event line (JOB_LOG verbose) gets
  ` · via MCP` only for MCP events. Events of the `system` actor (queue sync `status_changed`, tag engine
  `tags_operation_state`, mail) carry no `via`, also when a user call triggered them (a cancel that
  re-syncs the request, a queued tag operation cancelled at once): the user's own event next to them has it.

## Errors

Services throw `ServiceError { code, httpStatus, message, retryable, fields?, details, retryAfterSec?, codeInBody }`.
Anything else (console session / RPC / transport errors) passes through unchanged; the routes map those
with `knownErrorResponse` / `rpc_failed` as before.

- Dashboard: `serviceErrorBody(e)` = `{ error: message, code? (when codeInBody), fields?, ...details }`,
  plus `Retry-After` from `retryAfterSec`. `codeInBody: false` marks errors whose dashboard body never had a
  code (kept for compatibility); MCP should always report `code`.
- Common codes: `forbidden` (403), `not_found` (404), `invalid_input` / `invalid_param` / `invalid_request` /
  `invalid_id` / `validation_failed` (400), `rate_limited` (429, `retryAfterSec`), `remote_shell_unavailable` (503),
  `quota_disabled` (502), `tags_write_disabled` (403), `operation_running` (409), `confirm_mismatch` (422).

## File requests (`createFileRequestService`, `src/services/file-requests.ts`)

Ownership: non-admins only see their own requests; someone else's request answers `not_found` (never
`forbidden`, so ids are not confirmed).

| Function | R/W | Role | Gates / caps | Audit event |
|---|---|---|---|---|
| `createRequest(actor, { hostId, filePath, hostQuery?, reason? })` | W | user | hostId ≤ 128 (no whitespace), filePath ≤ 1024 (no NUL / line breaks, one pair of quotes stripped), hostQuery ≤ 256, reason ≤ 1000 → `validation_failed` with `fields`; remote shell gate → `remote_shell_unavailable` (503, `details.remoteShell`, `action`); `STORAGE_QUOTA_BYTES=0` → `quota_disabled` (502); other queue failures `queue_failed` (502) | `created` |
| `listRequests(actor, { all?, status?, q?, page?, perPage? })` | R | user; `all: true` admin | status one of the request statuses; q ≤ 200; perPage 1..100 | none |
| `getRequest(actor, id)` | R (audited) | owner or admin | | `viewed` |
| `listEvents(actor, id)` | R | owner or admin | | none |
| `cancelRequest(actor, id)` | W | owner or admin | status queued / waiting_for_host / retrieving (`invalid_state` 409); queue refuses → `not_cancellable` 409 | `cancelled` |
| `deleteContent(actor, id)` | W | owner or admin | status ready (`not_ready` 409); `not_supported` 501; `already_evicted` 409 | `content_deleted` |
| `downloadInfo(actor, id)` | R | owner or admin | | none (no bytes: status, ready, fileName, fileSize, archivePassword, contentExpiresAt, `path` and `url` of the request page; `url` needs `MAIL_BASE_URL`) |
| `prepareDownload(actor, id)` | W (audited) | owner or admin | status ready (`not_ready` 409); content gone → `content_evicted` / `content_unavailable` 410 | `downloaded` (+ downloadCount) |
| `listAudit(actor, { page?, perPage? })` | R | admin | perPage 1..200 | none |

## Quarantine (`createQuarantineAccess`, `src/services/quarantine.ts`)

Records are addressed with `{ id, on?, from?, to? }`: id = 24 hex characters (`invalid_id`), `on` = the
record's quarantine day (YYYY-MM-DD, from the list), from / to = the list window. Archives always carry the
quarantine archive password (`QUARANTINE_ARCHIVE_PASSWORD`, else `DOWNLOAD_ARCHIVE_PASSWORD`, else `infected`).

| Function | R/W | Role | Gates / caps | Audit event |
|---|---|---|---|---|
| `list(actor, { from?, to?, q?, host?, threat?, status?, sort?, dir?, page?, perPage?, refresh? })` | R | user | perPage 1..100 | none |
| `get(actor, ref)` | R | user | `not_found` 404 when not in the console's quarantine for that period | none (returns the record's audit history) |
| `retrieve(actor, { ...ref, force? })` | W (console) | user | rate limit 30 per user per 10 min (`rate_limited`); `retrieval_in_progress` / `record_busy` / `already_retrieved` 409; console refuses → `retrieval_not_allowed` 403 / `retrieval_rejected` 502 | `quarantine_retrieve` |
| `prepareDownload(actor, ref)` | W (audited) | user | ready archive only (`not_retrieved` / `archive_password_unknown` 409, `archive_unavailable` 410, `console_storage_failed` / `archive_too_large` 502) | `quarantine_download` |

## Console activity (`createActivityService`, `src/services/activity.ts`)

Inputs are query-shaped (`Record<string, unknown>`, the URL parameter names: `from`, `to`, `q`, `user`, `ip`,
`target`, `model`, `action`, `flag`, `sort`, `dir`, `page`, `per_page`, `state`, `endpoint`); strings or numbers.
Invalid values answer `invalid_param` (400, `details.param`). Only present while the activity lane is on.

| Function | R/W | Role | Gates / caps | Audit event |
|---|---|---|---|---|
| `listRecords(actor, input)` | R | user | per_page 1..100 | none |
| `facets(actor, input)` | R | user | | none |
| `overview(actor, input)` | R | user | | none |
| `listSessions(actor, input)` | R | user | | none |
| `getSession(actor, streamId)` | R | user | `invalid_id` / `not_found` | none |
| `getRecord(actor, recordId)` | R | user | `invalid_id` / `not_found` | none |
| `viewTranscript(actor, streamId)` | R (audited) | user | 120 views per user per 10 min (`rate_limited`); log not stored → 409 (`session_open`, `unavailable`, `failed`, `not_ready`) | `activity_session_log` (format text) |
| `prepareSessionLog(actor, streamId)` / `prepareRecordSessionLog(actor, recordId)` | W (audited) | user | 30 downloads per user per 10 min; one console try per session per minute | `activity_session_log` (format zip) |

## Custom detection rules (`createRulesService`, `src/services/rules.ts`)

Reads `rules.db` only (the rules lane fills it); no function calls the console, none changes a rule. Inputs are
query-shaped (`q`, `enabled` on/off, `severity`, `kind`, `hits`, `sort`, `dir`, `page`, `per_page`). Invalid values
answer `invalid_param` (400, `details.param`). Only present while the rules lane is on (`RULES_SYNC_INTERVAL_SEC` > 0).
Used by `/dashboard/api/rules` and the MCP tools `list_detection_rules` / `get_detection_rule`.

| Function | R/W | Role | Gates / caps | Audit event |
|---|---|---|---|---|
| `list(actor, input)` | R | user | per_page 1..100 | none |
| `get(actor, id, input)` | R | user | `invalid_id` / `not_found` (a rule id only alerts name answers `removed: true`); per_page 1..200 | none |
| `resolveName(actor, name)` | R | user | exact name, case-insensitive: `not_found` (`details.suggestions`), `ambiguous` 409 (`details.candidates`) | none |
| `requestRefresh(actor)` | W (lane request only) | user | | none |

## Tags (`createTagService`, `src/services/tags.ts`)

The **write gate** runs on every change, in this order: admin role, `TAGS_WRITE_ENABLED` (`tags_write_disabled`
403), then the per-user change limit (default 30 per 10 min, keyed by username; `rate_limited` with
`retryAfterSec`). It counts every gated call, also one that fails validation later. Only present with the
bulk tag editor.

| Function | R/W | Role | Gates / caps | Audit event |
|---|---|---|---|---|
| `writeStatus(actor)` | R | user | | none |
| `catalogue(actor, { q?, type? })` | R | user | q ≤ 256, type 0..99 | none |
| `tagDetail(actor, tagId)` | R | user | `unknown_tag` 404 | none |
| `preview(actor, body)` | W (no console write) | admin + write gate | host / tag caps of the preview (`too_many_hosts`, `nothing_selected`, `automatic_tag_readonly`, ...) | none; returns `previewToken` (signed, bound to the user, the target host set and the tag sets; expires) and `confirmCount` |
| `previewHosts(actor, token, { page?, perPage?, skipped? })` | R | admin, own preview (`preview_not_yours` 403) | `preview_expired` 410 | none |
| `startOperation(actor, { previewToken, confirmCount })` | W | admin + write gate, own preview | token must match the stored preview (`invalid_preview` 400); `confirmCount` must equal the token's count and the target count (`confirm_mismatch` 422, `details.confirmCount`); one operation at a time (`operation_running` 409) | `tags_operation_started` |
| `listOperations(actor, { page?, perPage? })` / `getOperation(actor, id)` / `operationHosts(actor, id, { result?, page?, perPage? })` / `operationReport(actor, id)` | R | admin | `not_found` 404 | none |
| `cancelOperation(actor, id)` | W | admin + write gate | `operation_finished` 409 | `tags_operation_cancel` (+ system `tags_operation_state` when a queued one is cancelled at once) |
| `revertPreview(actor, id)` | W (no console write) | admin + write gate | `not_revertible` 409 | none; returns a preview token like `preview` |
| `validateHostList(actor, { lines } \| { text })` | W (audited) | admin + write gate | list size caps (`host_list_too_large` 413) | `tags_hostlist_validated` (counts only) |
| `editTag(actor, tagId, { name?, description? })` | W (console) | admin + write gate | custom tags only; `tag_name_taken` 409; console session needed (`console_unavailable` 503) | `tags_tag_edited` |
| `deleteTag(actor, tagId)` | W (console) | admin + write gate | no running operation; no host carries it (`tag_in_use` 409) | `tags_tag_deleted` |

## Not in the service layer

Host search and host detail (`/api/inventory`, `InventoryStore`) are read-only inventory with no per-user
rule; status, health, mail and the firewall check stay in their routes. The byte responses (request file,
quarantine archive, session log ZIP, transcript text, operation CSV) stay in the routes: the routes call the
`prepare*` / `viewTranscript` / `operationReport` functions for authorisation and audit, then send the bytes.
