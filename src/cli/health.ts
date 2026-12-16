/**
 * Health commands of the operator CLI (docs/cli.md):
 *   doctor [--quick]     every check with its fix, grouped by area; exit 1 on an error finding
 *   config [--all]       the configuration in effect: names, sources and states (secrets as set / length only)
 *   version              build, Node, SQLite, schema version per database (and the server's build with --url)
 *   token explain -      why a pasted MCP access token is accepted or refused (src/mcp/auth.ts's own verifier)
 * Local checks read the environment (with Docker secrets loaded through src/server/secret-env.ts on a copy) and the
 * database files read-only; server checks go to the running server over loopback (src/cli/server.ts).
 */
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { decodeJwt, decodeProtectedHeader, type JWTPayload } from 'jose';
import { readMcpConfig } from '../mcp/config.js';
import { claimsToUser, createTokenVerifier, groupRefusal, McpAuthError } from '../mcp/auth.js';
import { readDigestConfig } from '../notify/digest-config.js';
import { readMailConfig } from '../notify/mailer.js';
import { readPublicApiConfig } from '../inventory/public-api-client.js';
import { buildInfo } from '../server/build-info.js';
import { CONSOLE_SESSION_FILE } from '../server/console-session-store.js';
import { DATABASE_FILES, databasePath, describeDataPaths, isMemoryPath } from '../server/data-dir.js';
import { normalizeSeed } from '../setup/totp.js';
import { absDataDir, dbFacts, diskFacts, quotaFacts, type DbFacts } from './db.js';
import { emit, flag, has, UnreachableError, UsageError, type Args, type CliIo, type Ctx, type Handler } from './common.js';
import { fact, findings, heading, line, paint, plain, table, worst, type Finding, type Out, type Severity } from './output.js';
import { describeTarget, diagnoseHeaders, getJson, serverTarget, type ServerTarget } from './server.js';

// ------------------------------------------------------------------ the configuration catalogue

/** `secret`: only "set" and the length are ever shown. `show`: the value is shown (non-secret settings only). */
interface VarSpec { name: string; area: string; secret?: boolean; show?: boolean; def?: string }

const v = (area: string, names: string, extra: Partial<VarSpec> = {}): VarSpec[] => names.split(' ').map(name => ({ name, area, ...extra }));

export const VARIABLES: readonly VarSpec[] = [
  ...v('console', 'BITDEFENDER_BASE_URL BITDEFENDER_WS_URL', { show: true }),
  ...v('console', 'BITDEFENDER_USERNAME BITDEFENDER_PASSWORD BITDEFENDER_MFA_SEED', { secret: true }),
  ...v('console', 'BITDEFENDER_PLAINTEXT_LOGIN BITDEFENDER_TLS_INSECURE CONSOLE_SESSION_PERSIST LOGIN_MAX_CONSECUTIVE_REJECTS RPC_TIMEOUT_MS REMOTE_SHELL_GATE', { show: true }),
  ...v('public api', 'BITDEFENDER_API_URL ENRICHER_BITDEFENDER_URL INVENTORY_SOURCE', { show: true }),
  ...v('public api', 'BITDEFENDER_API_KEY ENRICHER_BITDEFENDER_API_KEY', { secret: true }),
  ...v('server', 'PORT NODE_ENV LOG_LEVEL ALLOW_EXEC NODE_EXTRA_CA_CERTS SECRETS_DIR', { show: true }),
  ...v('server', 'HTTP_PROXY HTTPS_PROXY', { secret: true }),
  ...v('server', 'NO_PROXY', { show: true }),
  ...v('dashboard', 'DASHBOARD_REQUIRE_AUTH DASHBOARD_USER_GROUP DASHBOARD_ADMIN_GROUP DASHBOARD_THEME', { show: true }),
  ...v('data', 'DATA_DIR QUEUE_DB_PATH DASHBOARD_DB_PATH QUARANTINE_DB_PATH INVENTORY_DB_PATH PRESENCE_DB_PATH ERROR_LOG_DB_PATH ACTIVITY_DB_PATH TAGS_DB_PATH RULES_DB_PATH DIGEST_DB_PATH STORAGE_QUOTA_BYTES STORAGE_RETENTION_DAYS', { show: true }),
  ...v('downloads', 'DOWNLOAD_ARCHIVE_PASSWORD QUARANTINE_ARCHIVE_PASSWORD REMOTE_ARCHIVE_PASSWORD', { secret: true }),
  ...v('diagnose', 'ALLOW_DIAGNOSE DIAGNOSE_ALLOW_WRITE_RPC', { show: true }),
  ...v('diagnose', 'DIAGNOSE_TOKEN', { secret: true }),
  ...v('mcp', 'MCP_ENABLED MCP_RESOURCE_URL MCP_ISSUER MCP_JWKS_URL MCP_AUDIENCE MCP_REQUIRED_SCOPE MCP_ALLOWED_ALGS MCP_USER_GROUP MCP_ALLOWED_HOSTS MCP_LIVE_SEARCH_ENABLED MCP_WRITE_ACTIONS_ENABLED MCP_RESPONSE_ACTIONS_ENABLED', { show: true }),
  ...v('mail', 'MAIL_ENABLED SMTP_SERVER SMTP_PORT SMTP_SECURE SMTP_AUTHENTICATION EMAIL_FROM_ADDRESS MAIL_BASE_URL DIGEST_ENABLED DIGEST_TIME', { show: true }),
  ...v('mail', 'SMTP_USER_NAME SMTP_PASSWORD MAIL_BCC DIGEST_RECIPIENTS', { secret: true }),
];

/** Prefixes of the service's own settings: a set variable outside the catalogue is listed by name (value hidden). */
const PREFIXES = /^(BITDEFENDER_|ENRICHER_|MCP_|SMTP_|MAIL_|DIGEST_|DASHBOARD_|INVENTORY_|PRESENCE_|ACTIVITY_|RULES_|TAGS_|QUARANTINE_|STORAGE_|QUEUE_|DOWNLOAD_|ERROR_LOG_|CONSOLE_|DIAGNOSE_|ALLOW_|LOGIN_|JOB_|REMOTE_|WEBHOOK_|BDHELPER_)/;

export interface VarState { name: string; area: string; state: 'set' | 'unset'; source: 'env' | 'file' | 'path-missing' | '-'; hidden: boolean; value: string | null; length: number | null }

/** A URL without its user:password part; anything else unchanged. */
function noUserinfo(s: string): string {
  try { const u = new URL(s); if (u.username || u.password) { u.username = ''; u.password = ''; return u.href; } } catch { /* not a URL */ }
  return s;
}

export function varStates(ctx: Ctx, all: boolean): VarState[] {
  const specs: VarSpec[] = [...VARIABLES];
  for (const k of Object.keys(ctx.env).sort()) if (PREFIXES.test(k) && !specs.some(s => s.name === k)) specs.push({ name: k, area: 'other', secret: true });
  return specs.map(s => {
    const raw = ctx.env[s.name];
    const set = typeof raw === 'string' && raw.length > 0;
    const source = !set ? '-' : ctx.unresolved.has(s.name) ? 'path-missing' : ctx.fromFiles.has(s.name) ? 'file' : 'env';
    // A shown variable that holds key or certificate text (pasted where a path belongs) is hidden like a secret
    const secret = s.secret === true || !s.show || (set && /-----BEGIN /.test(String(raw)));
    return {
      name: s.name, area: s.area, state: set ? 'set' : 'unset', source, hidden: secret,
      value: set && !secret ? noUserinfo(String(raw)) : null,
      length: set && secret ? String(raw).length : null,
    } as VarState;
  }).filter(r => all || r.state === 'set' || VARIABLES.some(s => s.name === r.name && s.area === 'console'));
}

// ------------------------------------------------------------------ config

export const config: Handler = async (a, io, o, json, ctx) => {
  const rows = varStates(ctx, has(a, 'all'));
  table(o, ['area', 'variable', 'state', 'source', 'value'], rows.map(r => [r.area, r.name, r.state, r.source, r.state === 'unset' ? '' : r.hidden ? `(hidden, ${r.length} chars)` : r.value]));
  if (!has(a, 'all')) line(o, paint(o, 'gray', '(unset variables not shown except the console ones; --all shows every known variable)'));
  const fs1 = configFindings(ctx);
  if (fs1.length) { line(o); findings(o, fs1, { hideOk: true }); }
  emit(io, o, json, { variables: rows, findings: fs1 }, ctx);
  return worst(fs1) === 'error' ? 1 : 0;
};

// ------------------------------------------------------------------ checks

const f = (id: string, severity: Severity, title: string, detail = '', fix = ''): Finding => ({ id, severity, title, ...(detail ? { detail } : {}), ...(fix ? { fix } : {}) });

export function configFindings(ctx: Ctx): Finding[] {
  const env = ctx.env;
  const out: Finding[] = [];
  const missing = ['BITDEFENDER_BASE_URL', 'BITDEFENDER_USERNAME', 'BITDEFENDER_PASSWORD', 'BITDEFENDER_MFA_SEED'].filter(k => !(env[k] ?? '').trim());
  if (missing.length) out.push(f('config.console_missing', 'error', `Console not configured: ${missing.join(', ')} missing`, 'Console routes answer 503 and no background work starts.', 'Set them in the stack (Docker secrets for the password and seed), or use the admin setup page.'));
  else out.push(f('config.console', 'ok', 'Console credentials present (base URL, username, password, MFA seed)'));
  const base = (env.BITDEFENDER_BASE_URL ?? '').trim();
  if (base) {
    let u: URL | null = null;
    try { u = new URL(base); } catch { /* reported below */ }
    if (!u || !/^https?:$/.test(u.protocol)) out.push(f('config.base_url', 'error', 'BITDEFENDER_BASE_URL is not an absolute http(s) URL', '', 'Set the console URL, e.g. https://cloud.gravityzone.bitdefender.com'));
    else if (u.protocol !== 'https:') out.push(f('config.base_url_http', 'warn', 'BITDEFENDER_BASE_URL is plain http', 'Credentials and the session would travel unencrypted.', 'Use the https URL of the console.'));
  }
  const seed = env.BITDEFENDER_MFA_SEED;
  // The seed checker's reason quotes characters of the seed: only the verdict is used here
  if (seed && !normalizeSeed(seed).ok) out.push(f('config.mfa_seed', 'error', 'BITDEFENDER_MFA_SEED is not a valid base32 TOTP seed', 'Every login would fail at the 2FA step.', 'Paste the base32 secret (or the otpauth:// URI) of the service account again; the admin setup page checks it.'));
  if ((env.BITDEFENDER_TLS_INSECURE ?? '') === 'true') out.push(f('config.tls_insecure', 'warn', 'BITDEFENDER_TLS_INSECURE=true: console certificates are not verified', '', 'Trust the CA with NODE_EXTRA_CA_CERTS instead and remove the flag.'));
  const ca = (env.NODE_EXTRA_CA_CERTS ?? '').trim();
  if (/-----BEGIN /.test(ca)) out.push(f('config.ca_inline', 'error', 'NODE_EXTRA_CA_CERTS holds certificate text, not a path', '(contents not shown)', 'Node reads the variable as a file path: mount the bundle as a file (Docker secret) and set the variable to its path.'));
  else if (ca && !fs.existsSync(ca)) out.push(f('config.ca_missing', 'error', 'NODE_EXTRA_CA_CERTS names a file that does not exist', ca, 'Mount the CA bundle secret (the variable must stay a path).'));
  const pub = readPublicApiConfig(env);
  if (!pub.configured && pub.reason !== 'no_key') out.push(f('config.public_api', 'warn', `Public API key not usable: ${pub.message}`, '', 'Fix BITDEFENDER_API_KEY / BITDEFENDER_API_URL, or unset the key to use the console session for the hostname index.'));
  if (env.ALLOW_DIAGNOSE === 'true' && !(env.DIAGNOSE_TOKEN ?? '').trim()) out.push(f('config.diagnose_token', 'warn', 'ALLOW_DIAGNOSE=true but DIAGNOSE_TOKEN is not set', 'Every /api/diagnose route except har-expectations answers 403; the CLI\'s diagnose and console rpc cannot run.', 'Set DIAGNOSE_TOKEN (openssl rand -hex 32) as a Docker secret.'));
  if (env.DIAGNOSE_ALLOW_WRITE_RPC === 'true') out.push(f('config.diagnose_write', 'warn', 'DIAGNOSE_ALLOW_WRITE_RPC=true: /api/diagnose/rpc passes console writes', 'The CLI\'s console rpc still refuses anything off the read-only allowlist.', 'Turn it off again when the debugging is done.'));
  if (env.DASHBOARD_REQUIRE_AUTH === 'true') out.push(f('config.require_auth', 'info', 'DASHBOARD_REQUIRE_AUTH=true: dashboard APIs refuse loopback access', 'console status, mail test and the dashboard health check of doctor answer 401 from inside the container.', ''));
  const mcp = readMcpConfig(env);
  if (mcp.enabled) {
    for (const e of mcp.errors) out.push(f('config.mcp', 'error', `MCP: ${e}`, '/mcp answers 503 until it is fixed.', 'See docs/mcp.md.'));
    for (const p of [...mcp.writeActions.problems, ...mcp.liveSearch.problems, ...mcp.companions.problems, ...(mcp.includeOrganizationIncidentsProblem ? [mcp.includeOrganizationIncidentsProblem] : [])]) out.push(f('config.mcp_setting', 'warn', `MCP: ${p}`));
    if (!mcp.errors.length) out.push(f('config.mcp', 'ok', 'MCP endpoint configured'));
  }
  const mail = readMailConfig(env, undefined, ctx.fromFiles);
  for (const w of mail.warnings) out.push(f('config.mail', 'warn', `Mail: ${w}`));
  const digest = readDigestConfig(env);
  for (const w of digest.warnings) out.push(f('config.digest', 'warn', `Digest: ${w}`));
  if (digest.enabled && !mail.host) out.push(f('config.digest_no_relay', 'warn', 'DIGEST_ENABLED=true but SMTP_SERVER is not set: no digest is sent', '', 'Set SMTP_SERVER (and EMAIL_FROM_ADDRESS).'));
  return out;
}

export function secretFindings(ctx: Ctx): Finding[] {
  const out: Finding[] = [];
  if (ctx.secretError) out.push(f('secrets.unreadable', 'error', 'A Docker secret could not be read', ctx.secretError, 'Check the secret\'s mount and file mode; the server refuses to start the same way.'));
  for (const [name, p] of ctx.unresolved) out.push(f('secrets.path_missing', 'error', `${name} points at a secret file that does not exist`, p, 'Mount the Docker secret (the stack\'s secrets: list) or set the value directly.'));
  if (!out.length) out.push(f('secrets.ok', 'ok', ctx.fromFiles.size ? `${ctx.fromFiles.size} setting(s) read from the secrets directory` : 'No setting read from the secrets directory (values come from the environment)'));
  return out;
}

export function dataFindings(ctx: Ctx): Finding[] {
  const env = ctx.env;
  const out: Finding[] = [];
  const { warnings } = describeDataPaths(env);
  for (const w of warnings) out.push(f('data.path', /does not exist|not writable/.test(w) ? 'error' : 'warn', w, '', 'Mount the data volume at DATA_DIR (the image uses /app/data) and keep every *_DB_PATH inside it.'));
  const dir = absDataDir(env);
  if (!warnings.length) out.push(f('data.dir', 'ok', `Data directory ${dir} exists and is writable`));
  const disk = diskFacts(fs.existsSync(dir) ? dir : path.dirname(dir));
  if (disk) {
    const s: Severity = disk.free_pct < 5 ? 'error' : disk.free_pct < 10 ? 'warn' : 'ok';
    out.push(f('data.disk', s, `Free disk ${Math.round(disk.free / 1048576)} MiB (${disk.free_pct} %)`, '', s === 'ok' ? '' : 'Free space on the data volume: SQLite writes fail when it is full.'));
  }
  const q = quotaFacts(env);
  if (q.percent !== null) {
    const s: Severity = q.quota_bytes > 0 && q.percent >= 95 ? 'error' : q.quota_bytes > 0 && q.percent >= 80 ? 'warn' : 'ok';
    out.push(f('data.quota', s, `Retrieved files use ${q.percent} % of the storage quota (${q.files_held} file(s))`, `quota ${q.quota_bytes} bytes, retention ${q.retention_days} day(s)`, s === 'ok' ? '' : 'Delete downloaded content on the dashboard or raise STORAGE_QUOTA_BYTES; the sweep evicts the oldest first.'));
  }
  // The stored console session (live cookies): only its file mode is looked at, never its content
  const qp = databasePath('QUEUE_DB_PATH', env);
  if (!isMemoryPath(qp)) {
    const sp = path.join(path.dirname(path.resolve(qp)), CONSOLE_SESSION_FILE);
    try {
      const st = fs.statSync(sp);
      if (st.mode & 0o077) out.push(f('data.session_mode', 'warn', `${CONSOLE_SESSION_FILE} is readable by group or others (mode ${(st.mode & 0o777).toString(8)})`, 'It holds a live console session.', `chmod 600 ${sp}`));
    } catch { /* no stored session */ }
  }
  return out;
}

export function databaseFindings(ctx: Ctx, quick: boolean): { findings: Finding[]; facts: DbFacts[] } {
  const out: Finding[] = [];
  const facts = DATABASE_FILES.map(d => dbFacts(d.variable, ctx.env, { quickCheck: !quick, rowCounts: false }));
  for (const d of facts) {
    if (isMemoryPath(d.path)) { out.push(f(`db.${d.name}`, 'info', `${d.name}: in memory`)); continue; }
    if (!d.exists) { out.push(f(`db.${d.name}`, 'info', `${d.name}: ${path.basename(d.path)} not created yet`, d.path)); continue; }
    if (d.note) { out.push(f(`db.${d.name}`, 'error', `${d.name}: ${d.note}`, d.path, 'Check the file\'s owner and mode on the data volume.')); continue; }
    if (d.quick_check !== null && d.quick_check !== 'ok') { out.push(f(`db.${d.name}`, 'error', `${d.name}: integrity problem (${d.quick_check})`, d.path, 'Stop the service, copy the file, and restore from a backup or let the server recreate it.')); continue; }
    out.push(f(`db.${d.name}`, 'ok', `${d.name}: opens read-only${d.quick_check === 'ok' ? ', quick_check ok' : ''} (${d.journal_mode ?? '?'}, ${Object.keys(d.tables).length} tables)`));
  }
  return { findings: out, facts };
}

interface ApiHealth { status?: string; version?: string; services?: { authentication?: { connected?: boolean; lastError?: string | null } } }
interface DashHealth { level?: string; items?: Array<{ level: string; reason: string }> }
interface StateReport { findings?: Array<{ code: string; severity: string; title: string; detail?: string; remediation?: string }> }

export async function serverFindings(t: ServerTarget, ctx: Ctx, quick: boolean): Promise<{ findings: Finding[]; reachable: boolean; version: string | null }> {
  const out: Finding[] = [];
  let h: ApiHealth;
  try {
    h = (await getJson(t, '/api/health', {}, 5_000) ?? {}) as ApiHealth;
  } catch (e) {
    if (e instanceof UnreachableError) {
      out.push(f('server.unreachable', 'warn', `Server not reachable at ${describeTarget(t)}`, 'The live checks (console session, dashboard health, diagnose state) are skipped.', 'Start the service, or point --url at it (inside the container it listens on PORT, default 3000).'));
      return { findings: out, reachable: false, version: null };
    }
    out.push(f('server.health', 'error', `/api/health failed: ${(e as Error).message}`));
    return { findings: out, reachable: true, version: null };
  }
  const auth = h.services?.authentication;
  out.push(f('server.health', h.status === 'healthy' ? 'ok' : 'warn', `Server answers at ${describeTarget(t)}: ${h.status ?? '?'} (version ${h.version ?? '?'})`,
    auth?.connected ? 'Console session: connected' : `Console session: not connected${auth?.lastError ? ` (last error: ${auth.lastError})` : ''}`,
    h.status === 'healthy' ? '' : 'See `console status` and the admin setup page ("Retry login & start jobs").'));
  const mine = buildInfo(ctx.env).version;
  if (h.version && h.version !== mine) out.push(f('server.version', 'info', `This CLI is ${mine}, the server runs ${h.version}`, 'Run the CLI of the same image (docker exec into the running container).'));
  try {
    const d = (await getJson(t, '/dashboard/api/health', {}, 5_000) ?? {}) as DashHealth;
    if (!d.items?.length) out.push(f('server.dashboard', 'ok', 'Dashboard health: ok'));
    for (const i of d.items ?? []) out.push(f('server.dashboard', i.level === 'critical' ? 'error' : 'warn', `Dashboard health: ${i.reason}`, '', 'The Status page has the detail; `console status` adds the diagnose state.'));
  } catch (e) {
    out.push(f('server.dashboard', 'info', `Dashboard health not read: ${(e as Error).message}`));
  }
  if (!quick && ctx.env.ALLOW_DIAGNOSE === 'true' && (ctx.env.DIAGNOSE_TOKEN ?? '').trim()) {
    try {
      const s = (await getJson(t, '/api/diagnose/state', diagnoseHeaders(t, ctx.env), 15_000) ?? {}) as StateReport;
      for (const x of (s.findings ?? []).filter(x => x.severity === 'critical' || x.severity === 'warning').slice(0, 8)) {
        out.push(f(`state.${x.code}`, x.severity === 'critical' ? 'error' : 'warn', x.title, x.detail ?? '', x.remediation ?? ''));
      }
    } catch (e) {
      out.push(f('server.diagnose_state', 'info', `Diagnose state not read: ${(e as Error).message}`));
    }
  }
  return { findings: out, reachable: true, version: h.version ?? null };
}

/** MCP: the JWKS answers with keys of an allowed algorithm (network; skipped by --quick). */
export async function mcpFindings(ctx: Ctx, quick: boolean): Promise<Finding[]> {
  const cfg = readMcpConfig(ctx.env);
  if (!cfg.enabled) return [f('mcp.off', 'info', 'MCP endpoint off (MCP_ENABLED is not true)')];
  if (cfg.errors.length || !cfg.jwksUrl) return [f('mcp.config', 'error', 'MCP configuration has errors (see the config area)')];
  if (quick) return [f('mcp.jwks', 'info', 'JWKS reachability not checked (--quick)')];
  try {
    const res = await fetch(cfg.jwksUrl, { signal: AbortSignal.timeout(5_000), headers: { Accept: 'application/json' } });
    if (!res.ok) return [f('mcp.jwks', 'error', `JWKS answered HTTP ${res.status}`, cfg.jwksUrl, 'Check MCP_JWKS_URL (the provider\'s jwks/ URL) and that the container can reach it.')];
    const keys = ((await res.json()) as { keys?: Array<{ alg?: string; kty?: string }> }).keys ?? [];
    if (!keys.length) return [f('mcp.jwks', 'error', 'JWKS has no keys', cfg.jwksUrl, 'Select a signing key in the Authentik provider.')];
    return [f('mcp.jwks', 'ok', `JWKS reachable: ${keys.length} key(s) (${[...new Set(keys.map(k => k.alg ?? k.kty ?? '?'))].join(', ')})`)];
  } catch (e) {
    return [f('mcp.jwks', 'error', `JWKS not reachable (${(e as { cause?: { code?: string } }).cause?.code ?? (e as Error).name})`, cfg.jwksUrl, 'Every MCP request answers 503 while the keys cannot be read: check DNS, the proxy and NO_PROXY.')];
  }
}

// ------------------------------------------------------------------ doctor

export interface DoctorResult {
  version: string;
  areas: Array<{ area: string; findings: Finding[] }>;
  verdict: Severity;
  counts: Record<Severity, number>;
}

export async function runDoctor(a: Args, ctx: Ctx, quick: boolean): Promise<DoctorResult> {
  const t = serverTarget(a, ctx.env);
  const areas: DoctorResult['areas'] = [
    { area: 'configuration', findings: configFindings(ctx) },
    { area: 'secrets', findings: secretFindings(ctx) },
    { area: 'data', findings: dataFindings(ctx) },
    { area: 'databases', findings: databaseFindings(ctx, quick).findings },
    { area: 'server', findings: (await serverFindings(t, ctx, quick)).findings },
    { area: 'mcp', findings: await mcpFindings(ctx, quick) },
  ];
  const all = areas.flatMap(x => x.findings);
  const counts: Record<Severity, number> = { ok: 0, info: 0, warn: 0, error: 0 };
  for (const x of all) counts[x.severity]++;
  return { version: buildInfo(ctx.env).version, areas, verdict: worst(all), counts };
}

export function printDoctor(o: Out, r: DoctorResult, verbose: boolean): void {
  line(o, `${paint(o, 'bold', 'bdhelper doctor')} ${r.version}`);
  for (const x of r.areas) {
    line(o);
    heading(o, x.area);
    findings(o, x.findings, { hideOk: !verbose });
    if (!verbose && x.findings.every(y => y.severity === 'ok')) line(o, `${paint(o, 'green', 'OK   ')} all checks passed`);
  }
  line(o);
  line(o, `${paint(o, r.verdict === 'error' ? 'red' : r.verdict === 'warn' ? 'yellow' : 'green', `OVERALL ${r.verdict.toUpperCase()}`)}  errors ${r.counts.error} · warnings ${r.counts.warn} · info ${r.counts.info} · ok ${r.counts.ok}`);
}

export const doctor: Handler = async (a, io, o, json, ctx) => {
  const r = await runDoctor(a, ctx, has(a, 'quick'));
  printDoctor(o, r, has(a, 'verbose'));
  emit(io, o, json, r, ctx);
  return r.verdict === 'error' ? 1 : 0;
};

// ------------------------------------------------------------------ version

async function sqlite3Version(): Promise<string | null> {
  try { return String(((await import('sqlite3')) as unknown as { default?: { VERSION?: string }; VERSION?: string }).default?.VERSION ?? null); } catch { return null; }
}

export const version: Handler = async (a, io, o, json, ctx) => {
  const b = buildInfo(ctx.env);
  const mem = new DatabaseSync(':memory:');
  const nodeSqlite = String((mem.prepare('SELECT sqlite_version() AS v').get() as { v: string }).v);
  mem.close();
  const schemas = DATABASE_FILES.map(d => { const x = dbFacts(d.variable, ctx.env, { rowCounts: false }); return { name: d.name, path: x.path, exists: x.exists, user_version: x.user_version, tables: x.exists ? Object.keys(x.tables).length : null }; });
  let server: unknown = null;
  if (flag(a, 'url')) server = ((await getJson(serverTarget(a, ctx.env), '/health')) as { build?: unknown } | null)?.build ?? null;
  const data = { version: b.version, gitSha: b.gitSha, buildDate: b.buildDate, imageTag: b.imageTag, node: process.version, sqlite: { server_driver: await sqlite3Version(), cli: nodeSqlite }, databases: schemas, ...(server ? { server } : {}) };
  fact(o, 'version', b.version);
  fact(o, 'git sha', b.gitSha ?? 'unknown (local build: BDHELPER_GIT_SHA not baked)');
  fact(o, 'built', b.buildDate ?? 'unknown');
  fact(o, 'image tag', b.imageTag ?? 'unknown');
  fact(o, 'node', process.version);
  fact(o, 'sqlite', `${data.sqlite.server_driver ?? '?'} (server driver sqlite3) · ${nodeSqlite} (CLI reader node:sqlite)`);
  for (const s of schemas) fact(o, `schema ${s.name}`, s.exists ? `user_version ${s.user_version} · ${s.tables} tables` : 'no file yet');
  if (server) fact(o, 'server build', server);
  emit(io, o, json, data, ctx);
  return 0;
};

// ------------------------------------------------------------------ token explain

interface TokenExplanation {
  shape: string;
  header: { alg: string | null; kid: 'present' | 'none' } | null;
  claims: { sub: string | null; preferred_username: string | null; azp: string | null; iss: string | null; aud: string[]; scope: string[] | null; groups: string[]; exp: number | null; expires_in_sec: number | null } | null;
  checks: Finding[];
  accepted: boolean;
  status: number | null;
  reason: string | null;
  verdict: Severity;
}

/** The token, from stdin (`-`) or --token-file: never from argv (shell history, ps). */
export async function readToken(a: Args, io: CliIo, positional: string | undefined, ctx: Ctx): Promise<string> {
  const file = flag(a, 'token-file');
  let raw: string;
  if (positional === '-' || file === '-') raw = await io.readStdin();
  else if (file) raw = fs.readFileSync(file, 'utf8');
  else if (positional) throw new UsageError('pass the token on stdin (`-`) or with --token-file <path>, never as an argument (it would land in the shell history)');
  else throw new UsageError('token explain -   (reads the token from stdin)');
  const t = raw.trim().replace(/^Bearer\s+/i, '');
  if (!t) throw new UsageError('no token on stdin / in the file');
  ctx.redactor.addSecret(t);
  for (const part of t.split('.')) ctx.redactor.addSecret(part.length >= 16 ? part : null);
  return t;
}

export async function explainToken(token: string, ctx: Ctx, io: CliIo): Promise<TokenExplanation> {
  const cfg = readMcpConfig(ctx.env);
  const checks: Finding[] = [];
  const parts = token.split('.');
  const shape = parts.length === 3 ? 'compact JWS (3 parts)' : parts.length === 5 ? 'JWE (5 parts, encrypted)' : `${parts.length} part(s): not a JWT`;
  let header: TokenExplanation['header'] = null;
  let claims: TokenExplanation['claims'] = null;
  let p: JWTPayload | null = null;
  if (parts.length === 3) {
    try {
      const h = decodeProtectedHeader(token);
      header = { alg: typeof h.alg === 'string' ? h.alg : null, kid: h.kid ? 'present' : 'none' };
      p = decodeJwt(token);
    } catch { checks.push(f('token.decode', 'error', 'Header or payload is not valid base64url JSON')); }
  }
  const now = Math.floor((io.now ?? Date.now)() / 1000);
  if (p) {
    const s = (x: unknown): string | null => (typeof x === 'string' && x ? x : null);
    const aud = typeof p.aud === 'string' ? [p.aud] : Array.isArray(p.aud) ? p.aud.filter((x): x is string => typeof x === 'string') : [];
    const exp = typeof p.exp === 'number' ? p.exp : null;
    claims = {
      sub: s(p.sub), preferred_username: s(p.preferred_username), azp: s(p.azp), iss: s(p.iss), aud,
      scope: typeof p.scope === 'string' ? p.scope.split(' ').filter(Boolean) : null,
      groups: Array.isArray(p.groups) ? (p.groups as unknown[]).filter((g): g is string => typeof g === 'string') : [],
      exp, expires_in_sec: exp === null ? null : exp - now,
    };
    if (!cfg.enabled) checks.push(f('token.mcp_off', 'warn', 'MCP_ENABLED is not true here: /mcp is not mounted, every token is refused'));
    checks.push(header && cfg.allowedAlgs.includes(header.alg ?? '') ? f('token.alg', 'ok', `alg ${header.alg} allowed`) : f('token.alg', 'error', `alg ${header?.alg ?? '(none)'} not in MCP_ALLOWED_ALGS (${cfg.allowedAlgs.join(', ')})`, '', 'Select an RS256/ES256 signing key in the provider.'));
    checks.push(claims.iss === cfg.issuer ? f('token.iss', 'ok', 'iss matches MCP_ISSUER') : f('token.iss', 'error', `iss "${claims.iss ?? ''}" is not MCP_ISSUER "${cfg.issuer}"`, '', 'MCP_ISSUER must be the exact issuer of the provider\'s tokens (trailing slash included).'));
    checks.push(aud.includes(cfg.audience) ? f('token.aud', 'ok', 'aud contains MCP_AUDIENCE') : f('token.aud', 'error', `aud ${JSON.stringify(aud)} does not contain "${cfg.audience}"`, '', 'The provider\'s client id must equal MCP_AUDIENCE (default MCP_RESOURCE_URL).'));
    if (exp !== null) checks.push(exp + cfg.clockSkewSec >= now ? f('token.exp', 'ok', `not expired (${exp - now} s left)`) : f('token.exp', 'error', `expired ${now - exp} s ago`, '', 'Get a fresh token (the client refreshes it).'));
    checks.push(claims.scope && claims.azp ? f('token.shape', 'ok', 'access token shape (scope and azp present)') : f('token.shape', 'error', 'not an access token (scope or azp missing): an ID token?', '', 'The client must send the access token.'));
    if (cfg.requiredScope) checks.push(claims.scope?.includes(cfg.requiredScope) ? f('token.scope', 'ok', `scope ${cfg.requiredScope} present`) : f('token.scope', 'error', `scope ${cfg.requiredScope} missing`, '', 'Add the scope mapping to the provider and request it in the client.'));
  }
  let accepted = false;
  let status: number | null = null;
  let reason: string | null = null;
  if (cfg.enabled && !cfg.errors.length) {
    try {
      const verifier = createTokenVerifier(cfg, { ...(io.keys ? { keys: io.keys } : {}), ...(io.now ? { now: io.now } : {}) });
      const info = await verifier.verifyAccessToken(token);
      const user = (info.extra as { user: ReturnType<typeof claimsToUser> }).user;
      const refusal = groupRefusal(user, cfg.userGroup);
      if (refusal) { status = 403; reason = refusal; checks.push(f('token.group', 'error', `refused by the group gate: ${refusal}`, '', 'Add the user to the group in Authentik.')); }
      else { accepted = true; status = 200; checks.push(f('token.verified', 'ok', 'signature, claims and group gate pass: /mcp accepts this token')); }
    } catch (e) {
      if (e instanceof McpAuthError) { status = e.status; reason = e.reason; checks.push(f('token.verify', 'error', `/mcp refuses it (${e.status}): ${e.reason}`)); }
      else { reason = e instanceof Error ? e.message : String(e); checks.push(f('token.verify', 'error', `verification failed: ${reason}`)); }
    }
  } else if (cfg.enabled) {
    checks.push(f('token.config', 'error', 'The MCP configuration has errors: /mcp answers 503 (run `config`)'));
  }
  return { shape, header, claims, checks, accepted, status, reason, verdict: accepted ? 'ok' : 'error' };
}

export const token: Handler = async (a, io, o, json, ctx) => {
  if (a.cmd[1] !== 'explain') throw new UsageError('token explain -   (reads the MCP access token from stdin; never echoed)');
  const t = await readToken(a, io, a.cmd[2], ctx);
  const r = await explainToken(t, ctx, io);
  line(o, `shape ${r.shape}${r.header ? ` · alg ${plain(r.header.alg)} · kid ${r.header.kid}` : ''}`);
  if (r.claims) {
    const c = r.claims;
    table(o, ['claim (unverified until the signature passes)', 'value'], [
      ['sub', c.sub], ['preferred_username', c.preferred_username], ['azp', c.azp], ['iss', c.iss], ['aud', c.aud.join(' ')],
      ['scope', c.scope?.join(' ') ?? '(none)'], ['groups', c.groups.join(' ') || '(none)'], ['exp', `${c.exp ?? '-'}${c.expires_in_sec !== null ? ` (${c.expires_in_sec} s)` : ''}`],
    ]);
    line(o);
  }
  findings(o, r.checks);
  line(o);
  line(o, `verdict ${r.accepted ? 'ACCEPTED' : `REFUSED${r.status ? ` (${r.status})` : ''}`}`);
  emit(io, o, json, r, ctx);
  return r.accepted ? 0 : 1;
};
