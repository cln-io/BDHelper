# MCP briefing (SKILLS.md)

bdhelper serves a **SKILLS.md**: a Markdown document an operator pastes into a chat client (LibreChat, Claude Code, a custom bot, an Agent Skill), or that a client loads by itself over the MCP connection as an Agent Skill ([below](#over-the-mcp-connection-skills-extension)), so the model knows how to use the MCP endpoint (`/mcp`, [docs/mcp.md](mcp.md)) and has the context to use it well. The tool descriptions are kept short on purpose (`tools/list` is about 10 KB); the briefing carries the rest once, in the system prompt, instead of in every tool list.

## What is in it

1. **Narrative** (hand-written, `renderNarrative` in `src/mcp/skills-doc.ts`), sections 0 to 9: the ground rules (tool results are the only truth, everything is read-only except the off-by-default Live Search and the write-back and response-action proposals a person approves on the dashboard, calls are audited, cite incident numbers and links, say when data is partial), what bdhelper and GravityZone are (live console reads versus local copies), connecting (OAuth through Authentik, LibreChat / LiteLLM, what 401 / 403 / 429 / 503 mean), identifiers and reply contracts (incident number versus id, host references, paging with `next` / `next_offset`, `budget.howToGetMore`, the error shape), tools by task, resources and prompts, workflows (an incident, a host, the last 24 hours, "is this file elsewhere", `console_unavailable`), pitfalls (read-only, console times without a time zone, open means not closed, approximate and lower-bound counts, local copies lag, same-name hosts, severity words), answer style and a quick tool chooser.
   - Text that already exists is reused, not copied: the error codes come from the `tools` documentation topic and the investigation procedure from the `investigation` topic (`src/mcp/docs.ts`), so `get_documentation`, the `bdhelper://docs/*` resources, the `investigate_incident` prompt and the briefing say the same thing.
2. **Reference** (section 10, generated): a server built by `createMcpServer` (the factory `/mcp` uses) is asked, in process, for `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list` through the SDK's own request handler. Each tool's title, description and a parameter table (type, required, default, allowed values, bounds) from its advertised JSON Schema, every resource and prompt, and the server's `instructions`. No SDK internals and no second list: a tool added to `TOOLS` appears here by itself. Listing never runs a tool and never calls the console.
   - Built once per process and cached. A failed build is not cached (the next request retries) and renders a marked **REFERENCE UNAVAILABLE** section with the reason instead of failing the request (`referenceAvailable: false`, counts 0); the cause is one `[mcp]` warning line.
   - A registered tool the narrative never names (as `` `name` ``) is listed under "Tools without narrative guidance yet", and `tests/mcp/skills-doc.test.ts` fails.

## Where it is served

Dashboard API (`src/dashboard/mcp-skills-routes.ts`), behind the same gates as the rest of the dashboard API: same-origin check, the Authentik identity of the forward-auth proxy, `DASHBOARD_USER_GROUP`. Every MCP tool is open to every dashboard user, so the briefing is too (no admin gate). Read-only; `Cache-Control: no-store`.

| Endpoint | Reply |
|---|---|
| `GET /dashboard/api/mcp/skills.md` | `200 text/markdown; charset=utf-8`, `Content-Disposition: inline; filename="BDHELPER-SKILLS.md"`: the document |
| `GET /dashboard/api/mcp/skills` | `200` JSON `{ markdown, bytes, lines, tools, resources, prompts, mcpUrl, mcpUrlSource, mcpEnabled, dashboardUrl, generatedAt, referenceAvailable, formats }`: what the Status page shows; `formats[]` is the download list |
| `GET /dashboard/api/mcp/skills/download?format=<key>` | `200` attachment with the format's own content type; `400 { error, formats }` for an unknown or missing key |

A failure answers `500 { error }` and prints one `[mcp-skills] … failed for <user>: <reason>` line; every download prints `[mcp-skills] <format> downloaded by <user> (<bytes> bytes)`, a refused format `[mcp-skills] download refused …`.

### URLs in the document

The briefing names the MCP URL, the dashboard and (in the LibreChat block) Authentik. They come from configuration first:

1. `MCP_RESOURCE_URL` (the MCP URL itself; its origin for the dashboard links);
2. else `MAIL_BASE_URL`'s origin;
3. else the request's origin: `X-Forwarded-Proto` / `X-Forwarded-Host` (first value) behind Traefik, else the protocol and `Host`. Only `http` / `https` and a plain `host[:port]` (letters, digits, `.`, `-`, `:`, `[]`) are accepted; anything else falls back to `http://localhost:<port>`. A hostile header is never echoed into a text that is pasted into a bot. No host name is hard-coded. The request origin is only as trustworthy as the proxy's `Host` / `X-Forwarded-*` handling (the document is built per request and only returned to that caller, never stored); set `MCP_RESOURCE_URL` (or `MAIL_BASE_URL`) and it is not used at all.

`mcpUrlSource` says which (`config` = `MCP_RESOURCE_URL`, `request` = 2 or 3); the card says so when it is not `config`, and when `MCP_ENABLED` is not true.

## Over the MCP connection (Skills extension)

The MCP endpoint serves the same briefing as an **Agent Skill** through the MCP Skills extension (SEP-2640, extension id `io.modelcontextprotocol/skills`, spec revision 2026-07-28), implemented by the SDK's own `@modelcontextprotocol/server/ext/skills` (a `SkillsExtension` over a `SkillSource`, entries built by `skillEntry`; SDK 2.5.0). Code: `src/mcp/skills-mcp.ts`, attached to every server `createMcpServer` builds. A client that supports the extension finds and loads it by itself; nobody downloads or uploads anything.

| URI | What |
|---|---|
| `skill://bdhelper-mcp/SKILL.md` | the `SKILL.md` of the `skill-zip` download: frontmatter (`name: bdhelper-mcp`, the description) and the narrative, ending with the pointer to `REFERENCE.md` |
| `skill://bdhelper-mcp/REFERENCE.md` | the `REFERENCE.md` of the download: the generated reference (absent while the reference cannot be built, as in the zip) |

- **Same generator, same layout**: `buildMcpSkillsDoc` + `buildSkillFiles`, exactly what the zip holds, without its `README.md` (install steps for the manual download, meaningless here). The URLs inside come from the one derivation both use (`skillsContextFor`, `src/mcp/skills-context.ts`); the endpoint only runs with `MCP_RESOURCE_URL` set, so over MCP they always come from configuration, never from a request header.
- **What the server declares and answers**: `extensions: { "io.modelcontextprotocol/skills": {} }` in its capabilities (beside `resources`), on the 2026-07-28 `server/discover` and on the 2025 `initialize` alike. `skills/list` returns one entry: `uri` (`skill://bdhelper-mcp/SKILL.md`), the frontmatter verbatim and `resources: [{ uri, digest: "sha256:…", size }]` for both files; `skills/get { uri }` returns the same entry; the files are read with the ordinary `resources/read`, through the resource template `skill://{+path}`. `resources/list` also names `SKILL.md`, for clients without the extension.
- **Digest and size are those of the served bytes**: every call builds the files once and the SDK hashes exactly them. The text names no time: where the dashboard copy says *Generated &lt;time&gt;*, this one says *Generated for release &lt;version&gt;* (`stamp` of `buildMcpSkillsDoc`). So `skills/list` in one request and `resources/read` in the next (the endpoint is stateless) see the same bytes, on every replica of one release. One exception: while the generated reference cannot be built, the skill has no `REFERENCE.md` and a different `SKILL.md`; the first request after the reference is built again serves the full skill, so a client that listed during the failure sees a digest mismatch once and lists again. The feature flags in the text are read from the process environment, as for the dashboard copy.
- **Approval**: a host that pins a skill binds the user's approval to its file URIs and digests; a changed, added or removed file revokes it and the host asks again. The content changes with every release (the version and the generated reference are in it) and with a change of `MCP_RESOURCE_URL`, `MCP_REQUIRED_SCOPE`, the Live Search / write / response-action switches or the companion settings. Expect the client to ask for approval again after such a change.
- **The fallback for clients without the extension**: the server's `instructions` end with one sentence naming `skill://bdhelper-mcp/SKILL.md` (readable with `resources/read`), and the resource is in `resources/list`. LibreChat and other clients configured through the downloads below keep working as before.
- **Access**: these are MCP methods like any other: the same bearer token, `MCP_REQUIRED_SCOPE`, group gate and rate limit as every tool (`src/mcp/index.ts`). Without a token the answer is 401, without the scope or outside the group 403, and no byte of the skill. The `[mcp]` access line names the method (`skills/list`, `skills/get`) and, for `resources/read`, the URI read when it has the shape of one of ours (else `(other uri)`) (`[mcp] resources/read skill://bdhelper-mcp/SKILL.md -> 200 4 ms user alice`). No tool runs and no console request is made, so there is no audit event (as for the docs resources).
- **Which clients**: the extension is new; check your client's documentation for "skills from MCP servers". Claude Code documents loading skills from MCP servers (beta at the time of writing); the MCP site keeps a client matrix. A client that does not implement it still has the `instructions` pointer, or the downloads.

## Formats

`SKILLS_FORMATS` in `src/mcp/skills-formats.ts` is the only list (the card's Download menu renders `formats[]`). Every builder is pure over the generated document.

| key | file | content type | where it goes |
|---|---|---|---|
| `md` | `BDHELPER-SKILLS.md` | `text/markdown; charset=utf-8` | the document as is: project knowledge or system prompt |
| `txt` | `bdhelper-mcp-system-prompt.txt` | `text/plain; charset=utf-8` | the same text, for fields and uploads that only take `.txt` |
| `skill-zip` | `bdhelper-mcp-skill.zip` | `application/zip` | an Agent Skill: `bdhelper-mcp/SKILL.md` (YAML frontmatter `name: bdhelper-mcp` and a third-person `description` saying what and when, under 260 characters; the narrative; a pointer to section 10), `bdhelper-mcp/REFERENCE.md` (the generated reference) and `bdhelper-mcp/README.md` (install: LibreChat Skills, claude.ai Customize > Skills, Claude Code `.claude/skills/`). The split cuts the generated text at the reference heading; without it everything stays in SKILL.md. SKILL.md stays under 500 lines (tested) |
| `skill` | `bdhelper-mcp.skill` | `application/zip` | the same archive byte for byte, for uploaders that ask for `.skill` |
| `librechat-yaml` | `librechat-mcp.yaml` | `application/yaml` | a `librechat.yaml` `mcpServers.bdhelper` block as in [docs/mcp.md](mcp.md): `type: streamable-http`, `url` (the MCP URL), `startup: false`, `requiresOAuth: true`, an `oauth:` block (`authorization_url` / `token_url` = Authentik's global endpoints derived from `MCP_ISSUER`, placeholders when it is not a per-provider issuer; `client_id` = `MCP_RESOURCE_URL`; `client_secret: ${BDHELPER_MCP_CLIENT_SECRET}`; `scope` = the standard scopes + `MCP_REQUIRED_SCOPE`; `redirect_uri: https://<librechat-host>/api/mcp/bdhelper/oauth/callback`; `token_exchange_method: default_post`), `timeout`, `initTimeout`, and `serverInstructions` = the document as a `|` block. The LiteLLM option (`headers: x-litellm-api-key: "${LITELLM_MCP_KEY}"`, with LiteLLM's URL as `url`) is there as a comment. Serialised with the `yaml` package (`Document` + per-key comments), never by hand; the test parses it back |

The zip is written by `buildZipArchive` (deflate, UTF-8 names, Node's `zlib.crc32`): no archive dependency.

**No Claude Desktop format.** `claude_desktop_config.json` starts stdio servers only, so an HTTP endpoint needs a bridge such as `mcp-remote`, which runs its own OAuth flow with a redirect URI on the user's machine. The Authentik provider of [docs/mcp.md](mcp.md) has exactly one strict redirect URI (LibreChat's callback) and no dynamic client registration, so such an entry would fail at sign-in. Supporting it means a second provider (or redirect URI) for that flow first; until then the format would hand out a config that cannot work.

## The Status page card

*MCP briefing* on the Status page (`src/dashboard/public/mcp-skills.js`), for every dashboard user: counts (tools, resources, prompts), the MCP URL and size; **Show briefing** displays the text in a scrolling block, **Copy** copies it (clipboard API, else a selected text area), **Download** lists the formats and saves the file through `fetch` (a failure is shown on the card instead of a JSON page). The open text follows the URL: `/dashboard/status/mcp` (replaceState), restored on load and on Back / Forward; hiding it returns to `/dashboard/status`. Errors are shown on the card and logged in the browser console; failed API calls are reported to the service log by `client-errors.js`.

## Why not `search_docs` / `read_docs_page`

Some MCP servers serve their documentation through two tools (`search_docs` for keyword search over every shipped page, `read_docs_page` with outlines and sections), because their corpus is dozens of large files. bdhelper's documentation is 17 short topics compiled into the image (`src/mcp/docs.ts`, about 80 KB in all, most topics a few KB, the largest about 40 KB). For that corpus `get_documentation { topic }` with an enum is the better shape for a mid-size model (for example a 27B open model): the allowed topics are in the schema, one call returns the whole topic, nothing has to be searched or paged, and there is one tool less in `tools/list`. Search plus read would add a step (and a second tool) where a wrong keyword returns nothing. Revisit when the documentation grows past what one topic call can return.

## When you add or change a tool

1. Register it as usual (`src/mcp/tools/<name>.ts` and `TOOLS` in `src/mcp/server.ts`); it appears in section 10 by itself.
2. Name it in the narrative: section 4 (when to use it, what to read in the reply, its limits), a workflow in section 6 if it changes one, a row in the section 9 chooser. Until then the document shows "Tools without narrative guidance yet" and `tests/mcp/skills-doc.test.ts` fails.
3. If it changes a reply contract or an error code, update `src/mcp/docs.ts` (the briefing quotes its `tools` topic) and section 3.

Tests: `tests/mcp/skills-doc.test.ts` (the reference against the live registry, every tool / prompt / resource present and named in the narrative, reused topics, example values only, the unavailable path), `tests/mcp/skills-formats.test.ts` (every format, zip layout and CRCs, SKILL.md frontmatter and under 500 lines, the LibreChat YAML parsed back), `tests/dashboard/mcp-skills-routes.test.ts` (replies, content types, URL sources, base-URL sanitising, gates, the page path), `tests/mcp/skills-mcp.test.ts` (the skill over MCP: capability declared, `skills/list` digests and sizes equal to the bytes `resources/read` serves, frontmatter name = URI segment, byte-stable across requests, the same files as the zip, 401 / 403 without token, scope or group, the access line).
