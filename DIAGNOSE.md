# Diagnostics API (`/api/diagnose`)

> **Note.** These are the author's own observations of the GravityZone web console, made for interoperability with a tenant the author administers. They describe internal, undocumented interfaces that Bitdefender can change at any time. Hosts, ids, names and other values are examples only. This project is not affiliated with or endorsed by Bitdefender; see the [disclaimer](README.md#disclaimer-and-trademarks).

A troubleshooting API that replays the requests the GravityZone web console makes (taken from HAR
captures) against **your** console, from the API server. It reports a machine-readable result for each
step, so the output alone is enough to diagnose a problem:

- `status`: `pass`, `fail` or `skip`
- the exact request (method, URL, cookie names, body) and response (HTTP status, body up to 4 KB)
- `observed`: the key fields pulled out of the response
- `expected`: what the browser got, with the HAR entry it comes from
- `hint`: a suggested next step

From a shell in the container, the operator CLI runs these checks without curl: `node dist/cli/index.js diagnose`
(the staged checklist, `login=false` unless `--login`, never a shell), `console rpc <Action.method>` (allowlisted reads
only, also with `DIAGNOSE_ALLOW_WRITE_RPC=true`) and `console status` (includes `/api/diagnose/state`); it takes
`DIAGNOSE_TOKEN` from the environment or `/run/secrets`. See [docs/cli.md](docs/cli.md).

For first-time configuration (are the URL, password and MFA seed right, and what goes into `.env` / the
Swarm secrets?) operators have an admin-only setup page (see `deploy/swarm/bdhelper.md`). `/api/diagnose` is for
request-level debugging of a deployed configuration.

Secrets never appear in responses or logs. Cookie values (`PHPSESSID`, `deviceId`), the csrfToken, TOTP
codes, the MFA seed and the password are replaced by `<redacted:len=N>`. Any `csrfToken=` in a URL and
any `PHPSESSID=` or `deviceId=` pair in a string is redacted too.

## Enable

```bash
# .env (or the container environment)
ALLOW_DIAGNOSE=true             # required. Without it, every /api/diagnose route returns 403 with a hint
DIAGNOSE_TOKEN=<openssl rand -hex 32>   # required for every route except GET /har-expectations (header X-Diagnose-Token)
DIAGNOSE_ALLOW_WRITE_RPC=true   # optional. Lets /rpc call methods outside the read-only allowlist
ALLOW_EXEC=true                 # optional. Only needed to TYPE a command via POST /api/diagnose/ws
BITDEFENDER_TLS_INSECURE=true   # optional, last resort. TLS certificates are verified by default
```

Restart the server after you change these. Diagnostics give raw access to console RPCs, so turn them
off again when you are done.

Security controls:

- **Token.** Every `/api/diagnose` route except `GET /api/diagnose/har-expectations` requires the
  header `X-Diagnose-Token: $DIAGNOSE_TOKEN`, compared in constant time. That includes
  `GET /api/diagnose`, because it can log the client in and open a shell (`?shell=true`). If
  `DIAGNOSE_TOKEN` is unset, those routes return 403. `har-expectations` only needs `ALLOW_DIAGNOSE`.
- **Read-only allowlist.** `/rpc` accepts only the `action.method` pairs the stages use, plus these
  methods on any action: `readRecords`, `readRecordsNirvana`, `readSubTasks`, `getEntityInfo`,
  `getNodesForIncident`, `getAlertsForIncident`, `getXdrRisksSummary`, `getResponseActions`,
  `getIncidentsEntities`, `readViews`, `getAvailableUsersForAssigneeFilter` and
  `getCompanyCentralizedStorageLimit`. Anything else returns 403 unless `DIAGNOSE_ALLOW_WRITE_RPC=true`.
- **Custom detection rules.** The reads behind the Rules page are on the allowlist, so their live answers can be
  checked without a HAR: `DetectionRules.readRecords` (the rule list), `DetectionRules.getDetails`,
  `DetectionRules.getQuery`, `DetectionRules.getIncidentsGridFilterData` (names from the console's own scripts; no
  answer of the last three has been seen yet) and the alerts of an EDR incident, `EdrEvents.readRecordsByIncidentIds` /
  `EdrEvents.getEventDetails`, whose `userDetectionRuleId`, `userDetectionDetails` and `userDetectionRules` link an
  alert to the rule that raised it (null on every alert captured so far). Example:
  `{"service":"CCORE","kind":"model","action":"EdrEvents","method":"readRecordsByIncidentIds","data":{"incidentId":"<24 hex>","page":1,"limit":100}}`.
  The rule writes `DetectionRules.createRecords`, `updateRecords`, `removeRecords` and `startScan` are refused with 403
  **also with** `DIAGNOSE_ALLOW_WRITE_RPC=true`: this service never changes a rule.
- **No CORS.** `/api/diagnose/*` never sends `Access-Control-*` headers, whatever the global CORS
  setting, so browsers on other origins cannot read the output.
- **Rate limit.** 10 requests per minute per IP across `/api/diagnose/*`. Over the limit you get 429
  with `Retry-After`.
- **TLS.** Certificates are verified by default. With `BITDEFENDER_TLS_INSECURE=true` the report
  carries `"warnings": ["TLS verification disabled"]`.

## Endpoints

### 1. `GET /api/diagnose`: the staged checklist

```bash
B=http://localhost:3000

# Basic run (logs the API's client in if it has no session)
curl -s -H "X-Diagnose-Token: $DIAGNOSE_TOKEN" "$B/api/diagnose" > diagnose.json

# Also resolve a host and look at one incident (auto = first incident in the list)
curl -s -H "X-Diagnose-Token: $DIAGNOSE_TOKEN" "$B/api/diagnose?host=MY-HOSTNAME&incident=auto" > diagnose.json

# Also test the remote-shell websocket. This opens a REAL shell session on the endpoint for about 3 s
# and types nothing. endpoint=auto uses the endpointId that device_resolve found for ?host=
curl -s -H "X-Diagnose-Token: $DIAGNOSE_TOKEN" "$B/api/diagnose?host=MY-HOSTNAME&endpoint=auto&shell=true" > diagnose.json

# Websocket authenticate only (no shell, no endpoint)
curl -s -H "X-Diagnose-Token: $DIAGNOSE_TOKEN" "$B/api/diagnose?ws=auth" > diagnose.json
```

Query parameters:

| param | effect |
|---|---|
| `login=false` | Skip the login stage. Stages that need a session are then `skip` unless the client is already logged in |
| `login=force` | Call `authenticate()` even if the client thinks it is logged in. This uses one TOTP code |
| `host=NAME` | `device_resolve` stage. The console matches names by case-insensitive prefix |
| `incident=<_id>` or `incident=auto` | `incident_detail` stage. Add `incidentType=1` or `2` if the incident is not in the first 5 |
| `endpoint=<endpointId>` or `endpoint=auto`, with `shell=true` | `ws_handshake` with stream-start |
| `ws=auth` | `ws_handshake` with the WS authenticate step only |
| `cookies=all` (default), `phpsessid` or `none` | Which client cookies are sent on the WS upgrade |
| `only=a,b` / `skip=a,b` | Run only, or skip, these stage ids. `only` must include `login` and `network_root` for the stages that need them |

The stages run in this order:

| id | what | pass when |
|---|---|---|
| `product_info` | `SecurityManager.getProductInfo`, anonymous | `result.microservicesUrl` present |
| `captcha` | `getLoginFormCaptcha`, anonymous | `result === null` (this null is a success) |
| `auth_key` | `getAuthenticationKey`, anonymous | PEM RSA key. Reports key bits and that there is no `hash` field |
| `session_probe` | `getUserInfo` with a fresh jar and with the client's cookies | both are classified as `none`, `pending2fa` (code 9) or `ok` |
| `login` | `ensureSession()` or `authenticate()`, traced | `getUserInfo` returns a user and the client holds a csrfToken. `observed.path` says whether 2FA was submitted or the user object came back directly, and `observed.loginTrace` lists every RPC sent, with response classes only |
| `network_root` | `ProtectedEntitiesEPS.getRoot` (CCORE/model) | `_id`, used as nodeId and companyId |
| `devices_ceps` | `readRecordsNirvana` on **CEPS**/model, limit 5, plus the same call on CCORE | CEPS items carry `specifics.isOnline`. `observed.ccoreVariant.accepted` answers whether CCORE also routes this call |
| `device_resolve` | `readRecordsNirvana` filtered by name | at least one match. Reports endpointId, protectedEntityId, isOnline and hasRemoteAccess |
| `incidents_list` | `UnifiedIncidents.readRecords` status [1,2,3,4], plus [3] and [4] with limit 1 | `data[]`. Reports type and status counts. `statusProbe` gives one incident `number` per status |
| `incident_detail` | type 1: `XdrAlerts`, `XdrNodes`, `XdrRisks`. Type 2: `EdrNodes.getNodesForIncident` (+ `EdrNodes.readRecords` as a probe) | every call for that type returns `type:"rpc"` |
| `quarantine_list` | `QuarantineEndpoints.readRecords` on **CloudEndpoints**/model over 30 days, plus CCORE | `data[]` |
| `tasks_list` | `Tasks.readRecords` on CloudEndpoints/model over 7 days | `data[]`. Reports statuses and types |
| `ws_discovery` | microservicesUrl to `wss://<wbs>/services-v2/?EIO=4&transport=websocket`, plus an HTTPS reachability check | the wbs host answers with any HTTP status |
| `ws_handshake` | Socket.IO connect, then `authenticate` (ack), then `stream-start` (ack) with a fresh TOTP. Collects acked `stream-message`s for 3 s, then streamStop | both acks are `success:true` and at least one stream-message arrives |
| `storage_limit` | `Company.getCompanyCentralizedStorageLimit {profile:"remoteAccess"}` | the result is a number |

### 2. `POST /api/diagnose/rpc`: raw RPC passthrough

Use this to test any RPC shape without redeploying.

```bash
curl -s -X POST "$B/api/diagnose/rpc" -H "X-Diagnose-Token: $DIAGNOSE_TOKEN" -H 'Content-Type: application/json' -d '{
  "service": "CEPS", "kind": "model",
  "action": "ProtectedEntitiesEPS", "method": "readRecordsNirvana",
  "data": {"page":1,"limit":5,"viewType":10,"nodeId":"<rootId>","additionalFilters":{"depth":1,"type":["computers","virtualMachines"],"managedNetworkV2":1,"unmanagedNetworkV2":1,"roleNetworkV2":["endpoint"]},"filter":[],"paginationType":0}
}'
```

- `service` is one of `CCORE`, `CEPS`, `CloudEndpoints` or `Integration`. `kind` is `model` (default) or `system`. `action` and `method` must be identifiers. Anything else returns 400.
- Optional fields:
  - `jar`: `"client"` (default) uses the API's session. `"anon"` uses a fresh cookie jar.
  - `csrf: false` leaves `?csrfToken=` out of the URL.
  - `ensureSession: false` skips the automatic login.
  - `via: "client"` goes through the client's own `makeModelRequest` or `makeAuthenticatedRequest` instead of the raw transport. Use it to compare the two.
- The response contains `request`, `response.status`, `response.body` (up to 64 KB), `classification` (`result`, `exception`, `http_error`, `non_json` or `transport_error`) and `ms`.

### 3. `POST /api/diagnose/ws`: remote-shell websocket probe

```bash
# Handshake + 3 s of output (opens a real shell, types nothing)
curl -s -X POST "$B/api/diagnose/ws" -H "X-Diagnose-Token: $DIAGNOSE_TOKEN" -H 'Content-Type: application/json' \
  -d '{"endpointId":"<24-hex endpointId>","seconds":3}'

# Type a command (needs ALLOW_EXEC=true): one base64 frame per character + Enter, like the browser
curl -s -X POST "$B/api/diagnose/ws" -H "X-Diagnose-Token: $DIAGNOSE_TOKEN" -H 'Content-Type: application/json' \
  -d '{"endpointId":"<endpointId>","command":"whoami","seconds":5}'

# Same, but send the whole line in ONE frame (tests whether the server accepts pasted input)
curl -s -X POST "$B/api/diagnose/ws" -H "X-Diagnose-Token: $DIAGNOSE_TOKEN" -H 'Content-Type: application/json' \
  -d '{"endpointId":"<endpointId>","command":"whoami","oneFrame":true}'

# Websocket auth only, trying which cookies authenticate the WS
curl -s -X POST "$B/api/diagnose/ws" -H "X-Diagnose-Token: $DIAGNOSE_TOKEN" -H 'Content-Type: application/json' -d '{"authOnly":true,"cookies":"phpsessid"}'
```

- `seconds` can be 1 to 15. The whole probe has a hard cap of 20 s.
- Optional fields are `cols` and `rows` (default 112x39, as in the HAR).
- The report contains:
  - `connect`: socket id and the error if it failed
  - `authenticate` and `streamStart`: what was sent, the ack and the error. `combinedStreamIdMatches` checks that the server returned `<socket.id>-<uuid>`
  - `rateLimit`
  - `messages`: count, payload types, time to the first message and to the prompt, and how many we acked
  - `command`: keystroke acks and the decoded output
  - `eventsIn` and `eventsOut`: every event name seen
  - `frames`: the raw engine.io frames, `420[...]`, `430[...]` and so on, 300 chars each, up to 250 frames
  - `verdict`

### 4. `GET /api/diagnose/har-expectations`

Returns static JSON with the browser's request and response for every stage, taken from the HARs, so
results can be compared offline.

### 5. `GET /api/diagnose/connectivity`: the connectivity chain

The same runner as the admin setup page ("Check the running configuration"), against the running
configuration, with a **throwaway** login (its own cookie jar; the server's shared session is never
touched). It walks

`config → dns → tcp → tls → http → auth → probe → ws`

| Step | What it proves |
|------|----------------|
| `config` | Which `BITDEFENDER_*` keys are set and where from (`env`, `file` = `/run/secrets/<NAME>`, `default`); never values. Proxy mode for the console host (`proxy` / `bypassed` / `none`) from `HTTP(S)_PROXY` + `NO_PROXY` (exact host, `.suffix` / `*.suffix`, CIDR, `*`, optional `:port`); **warn** when the console host is not in `NO_PROXY` |
| `dns` | The host resolves (addresses) |
| `tcp` | `host:port` accepts a connection (direct, like the client) |
| `tls` | Handshake with the client's trust (Node roots + `NODE_EXTRA_CA_CERTS`): subject, issuer, validTo, daysLeft, altNames. Untrusted / self-signed is a **fail**, or a **warn** with `BITDEFENDER_TLS_INSECURE=true` |
| `http` | `GET /` without credentials: any HTTP status proves reach; server header, clock skew (TOTP!) |
| `auth` | The HAR login flow: anonymous `getProductInfo` + `getAuthenticationKey`, then `authenticate` → `submitTwoFactorCode` → `getUserInfo` + `getRoot`. `evidence.reason` distinguishes `credentials_rejected`, `totp_rejected`, `two_factor_error`, `captcha`, `locked`, `no_csrf_token`, `network` |
| `probe` | One `CEPS ProtectedEntitiesEPS.readRecordsNirvana` page (limit 1) → device count |
| `ws` | Socket.IO connect + `authenticate` ack (`?endpointId=<id>` adds `stream-start`; no command is ever typed). `?ws=false` skips it |
| `api_key` | Only when a GravityZone Public API key is configured (`BITDEFENDER_API_KEY` / `ENRICHER_BITDEFENDER_API_KEY`): runs whatever the console steps did. Direct: DNS → TCP → TLS to the API host (`BITDEFENDER_API_URL`, default the console); proxied (`HTTP(S)_PROXY` applies, host not in `NO_PROXY`): TCP to the proxy, the rest through the CONNECT tunnel. Then `general.getApiKeyDetails`: `httpStatus`, `enabledApis`, `networkApi`, scope names the answer carries, `callMs`. **fail**: 401 (key wrong/revoked), 403 (API not enabled for the key), `network` missing from `enabledApis` (the hostname index needs it), non-JSON answer (SSO/proxy page). **warn**: the console host is proxied, TLS accepted only because verification is off, `BITDEFENDER_API_URL` unset |

Each step: `{key, label, status: ok|warn|fail|skipped, durationMs, detail, evidence (scalars), hint?, skippedBecause?, excerpt?}`.
A fail on dns/tcp/tls/http or a failed login skips the rest (`skippedBecause`). Verdict: any fail →
`failed`, any warn → `degraded`, else `healthy`; missing credentials → `not_configured` (the `config`
step names the keys). This route works while the console is unconfigured (no 503).

The `api_key` step alone is "Test API key" on the admin setup page.

```bash
curl -s -H "X-Diagnose-Token: $T" "$B/api/diagnose/connectivity?ws=false" | jq '{verdict, headline, likelyCause}'
curl -sN -H "X-Diagnose-Token: $T" "$B/api/diagnose/connectivity?stream=1"   # SSE: plan, step…, state, report
```

### Firewall check: `GET /dashboard/api/network` (admin, Status page "Firewall check")

No login. One button tests every destination this service needs, from inside the container, and writes
the firewall request. Targets come from the running configuration and two anonymous console RPCs:
the console (`BITDEFENDER_BASE_URL`), the SSO login host (`getSsoDomain`, string or `{domain}`, the
password step of the login), the websocket host (`getProductInfo.microservicesUrl`, else
`BITDEFENDER_WS_URL`), the Public API host (`BITDEFENDER_API_URL` / `ENRICHER_BITDEFENDER_URL`) and the
HTTPS proxy (`HTTPS_PROXY`, TCP only). A destination named twice is one row. Each: DNS, direct TCP
connect (5 s), TLS handshake, `GET /`; all in parallel, the run capped at about 8 s (if the console does
not answer the discovery RPCs within 3 s, the SSO/websocket rows fall back to `BITDEFENDER_WS_URL` and a
note). The console client always connects directly, so those hosts are checked direct (a note says when
one is missing from `NO_PROXY`); a Public API host outside `NO_PROXY` is reported as reached through the
proxy.

| Verdict | Meaning |
|---------|---------|
| `reachable` | TCP + TLS handshake complete (an untrusted certificate is a hint, not a firewall verdict) |
| `blocked` | The connect times out (silent drop) or there is no route (`EHOSTUNREACH`) |
| `refused` | `ECONNREFUSED` / RST: a rejecting firewall or nothing listening |
| `dns-failed` | The name does not resolve from the container |
| `tls-error` | TCP opens, the TLS handshake fails (SSL/application inspection, not an HTTPS port) |
| `unknown` | The check did not finish (time cap) |

Answer: `{generatedAt, sourceNode (container hostname), durationMs, targets[{key, label, host, port,
purpose, source, via, status, addresses, tcpMs, tlsAuthorized, httpStatus, server, error, hint}],
unreachable, notes[], ticket}`. `ticket` is plain text: "outbound TCP 443 from the swarm node(s)
hosting the bdhelper service to …", every destination with host, IP(s), port, purpose and either
"already allowed, keep" or "NEW, currently dropped". No secrets (proxy userinfo is stripped).
12 runs/min per IP.

### 6. `GET /api/diagnose/state`: why is nothing moving?

Local state only (plus the cached session probe): console configured / session / last login and last
login error, both queue workers (running, last cycle, pending vs processing, oldest pending job,
oldest processing claim, last completion / failure, stored job errors), inventory lanes (stale,
lastError, consecutive failures), storage quota, and a ring buffer of the last 200 warn/error log
lines (redacted). Output: `findings[] {code, severity critical|warning|info|ok, title, detail,
remediation}` ranked most likely cause first, `likelyCause`, `errorShapes[]` (messages grouped with
ids / hex / numbers collapsed), `recentErrors[]`, `timeline[]`.

It cannot see the console side (whether jobs would succeed, host online state), only what this
process recorded; run the connectivity chain for that. "Copy diagnostics" on the admin setup page combines
both with the configuration and status, redacted.

## What to paste back

1. Paste the **whole** JSON from `GET /api/diagnose?host=<a real hostname>&incident=auto`. It is
   already redacted, but skim it once for anything your organisation treats as sensitive, such as
   hostnames or user names.
2. If `ws_discovery` passes, also run `...&endpoint=auto&shell=true`, or `POST /api/diagnose/ws`, and
   paste the `ws_handshake` stage or the `report`.
3. Answer the UI check from `incidents_list.hint`. Open the incidents whose numbers are in
   `observed.statusProbe.status3.number` and `status4.number`, and say which one the console labels
   *Closed* and which *False positive*.
4. If something fails, say what you changed between runs (env, restart, client version).

## Example of a healthy run (abridged)

```json
{
  "summary": { "pass": 15, "fail": 0, "skip": 0, "failed": [] },
  "env": { "baseUrl": "https://console.example", "hasMfaSeed": true, "nodeVersion": "v26.15.0", "logLevel": "info", "tlsVerify": true,
           "clientCapabilities": { "ensureSession": true, "probeSession": true, "authenticate": true, "makeRequest": true } },
  "stages": [
    { "id": "product_info", "status": "pass", "ms": 41,
      "request": { "method": "POST", "url": "https://console.example/webservice/CCORE/system", "cookieNames": ["lang"],
                   "body": { "action": "SecurityManager", "method": "getProductInfo", "data": {}, "type": "rpc", "tid": 1 } },
      "response": { "status": 200, "contentType": "text/javascript;charset=UTF-8", "setCookieNames": ["PHPSESSID"], "body": { "type": "rpc", "result": { "microservicesUrl": "https://wbs.example:443/" } } },
      "observed": { "microservicesUrl": "https://wbs.example:443/", "rpc": { "kind": "result", "resultKind": "object" } },
      "expected": "login.ndjson #42: result.microservicesUrl is an https URL", "hint": "" },
    { "id": "captcha", "status": "pass", "observed": { "resultIsNull": true } },
    { "id": "auth_key", "status": "pass", "observed": { "isPem": true, "pemLength": 451, "modulusBits": 2048, "hasHashField": false } },
    { "id": "session_probe", "status": "pass", "observed": { "anonymous": "none", "client": "none", "clientIsAuthenticatedFlag": false } },
    { "id": "login", "status": "pass",
      "observed": { "via": "ensureSession", "path": "2fa_submitted", "csrfTokenPresent": true, "csrfTokenLength": 40, "sessionAfter": "ok",
                    "cookieNamesAfter": ["lang", "PHPSESSID", "deviceId"],
                    "loginTrace": [ { "method": "getAuthenticationKey", "responseType": "rpc", "resultKind": "string" },
                                    { "method": "authenticate", "responseType": "exception", "code": 9, "exceptionType": "Exceptions\\WaitingForTwoFactorAuthenticationConfirmation" },
                                    { "method": "submitTwoFactorCode", "responseType": "rpc", "resultKind": "object" } ] },
      "request": { "url": "https://console.example/webservice/CCORE/system", "cookieNames": ["lang", "PHPSESSID", "deviceId"] } },
    { "id": "network_root", "status": "pass", "observed": { "rootId": "673d...09f2" } },
    { "id": "devices_ceps", "status": "pass",
      "request": { "url": "https://console.example/webservice/CEPS/model?csrfToken=<redacted:len=40>" },
      "observed": { "count": 5, "itemsWithSpecificsIsOnline": 5, "ccoreVariant": { "accepted": false, "rpc": { "kind": "exception" } } } },
    { "id": "device_resolve", "status": "pass",
      "observed": { "matchCount": 1, "exactMatch": true, "chosen": { "name": "MY-HOSTNAME", "protectedEntityId": "67ec...415b", "endpointId": "67ec...415a", "isOnline": true, "hasRemoteAccess": true } } },
    { "id": "incidents_list", "status": "pass",
      "observed": { "total": 1593, "typeDistribution": { "1": 3, "2": 2 }, "statusProbe": { "status3": { "number": 1701, "status": 3 }, "status4": { "number": 1650, "status": 4 } } } },
    { "id": "incident_detail", "status": "pass",
      "observed": { "incidentType": 1, "calls": [ { "call": "XdrAlerts.getAlertsForIncident", "resultTopKeys": ["alerts", "groups"] },
                                                   { "call": "XdrNodes.getNodesForIncident", "resultTopKeys": ["nodes", "groups", "transitions"] },
                                                   { "call": "XdrRisks.getXdrRisksSummary", "resultTopKeys": ["rootCause", "riskManagement", "cloudSecurity"] } ] } },
    { "id": "quarantine_list", "status": "pass", "observed": { "count": 12, "actionStatuses": { "0": 11, "7": 1 } } },
    { "id": "tasks_list", "status": "pass", "observed": { "count": 4, "statuses": { "3": 4 }, "types": { "1058304": 1, "1054721": 3 } } },
    { "id": "ws_discovery", "status": "pass", "observed": { "resolvedWss": "wss://wbs.example/services-v2/?EIO=4&transport=websocket", "reachability": { "reachable": true, "status": 400 } } },
    { "id": "ws_handshake", "status": "pass",
      "observed": { "connect": { "ok": true, "socketId": "8Bf1Athu..." },
                    "authenticate": { "ok": true, "ms": 7, "ack": { "jsonrpc": "2.0", "id": "d5c4...", "result": { "success": true } } },
                    "streamStart": { "ok": true, "ms": 451, "ack": { "success": true, "streamId": "8Bf1Athu...-ef80f9c8-..." }, "combinedStreamIdMatches": true },
                    "rateLimit": { "maxBytesPending": 1024000, "maxMessagesPending": 10000, "minBytesPerMessage": 10 },
                    "messages": { "count": 4, "payloadTypes": { "data": 4 }, "promptSeen": true, "promptAfterAckMs": 2205, "ackedByUs": 4 },
                    "eventsIn": { "rate-limit": 1, "stream-message": 4 },
                    "frames": [ { "t": 1, "dir": "send", "frame": "40" },
                                { "t": 9, "dir": "send", "frame": "420[\"authenticate\",{...}]" },
                                { "t": 16, "dir": "recv", "frame": "430[{\"jsonrpc\":\"2.0\",...,\"result\":{\"success\":true}}]" },
                                { "t": 17, "dir": "send", "frame": "421[\"stream-start\",{...\"authCode\":\"<redacted:len=6>\"...}]" } ] } },
    { "id": "storage_limit", "status": "pass", "observed": { "bytes": 2684354560, "gib": 2.5 } }
  ]
}
```

## Reading common failures

### Login answers HTTP 200 with an empty body, then `getUserInfo` is `null`

The console host ignores an RSA-encrypted login posted directly to it; the browser does that step on the host
returned by `getSsoDomain`. bdhelper retries with the plaintext form automatically (`loginAttempts: encrypted →
plaintext` in the Login row).

### WebSocket connects but `authenticate` gets no ack

The Socket.IO handshake to the microservices host succeeded but the forwarded session cookies were not accepted
by the WebSocket service. Compare the `Cookie`/`Origin` headers of the upgrade request with a browser capture
(`research/*.har`, the `services-v2` entry) and check that `lang`, `deviceId` and `PHPSESSID` are all forwarded.

- **`api_key` fails with HTTP 401**: the key is wrong, revoked or expired; create one in Control Center → My Account → API keys. **HTTP 403** or `networkApi: false`: edit the key and enable the Network (and General) API. **DNS/TCP fail to `cloudgz.gravityzone.bitdefender.com`**: the cloud API is on the internet; set `HTTPS_PROXY` and keep the host out of `NO_PROXY`. An on-prem console host belongs **in** `NO_PROXY`.

- **`product_info` fails with `transport_error`**: DNS, proxy or TLS problem between the API server and the console. Check `BITDEFENDER_BASE_URL`. For a corporate CA, set `NODE_EXTRA_CA_CERTS`; use `BITDEFENDER_TLS_INSECURE=true` only as a last resort.
- **`session_probe` hint says MISMATCH**: the client thinks it is logged in but the server disagrees. The session is stale. Run with `login=force`.
- **`login` fails with "2FA not triggered"**: the server remembered the device and skipped 2FA, but the client insists on it. The bug is in the client.
- **`devices_ceps` passes but `ccoreVariant.accepted=false`**: any code that posts `readRecordsNirvana` to CCORE is broken.
- **`ws_handshake.authenticate` times out**: the WS is not authenticated by the cookies that were sent. Retry with `cookies=phpsessid` or `cookies=none` and compare.
- **`ws_handshake` stream-start ack `success:false`**: wrong endpointId (it must be `specifics.endpointId`, not the protected-entity `_id`), the endpoint is offline, or the TOTP was rejected.
