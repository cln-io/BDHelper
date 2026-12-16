/**
 * Live commands of the operator CLI (docs/cli.md). All of them go through the RUNNING server (src/cli/server.ts):
 * the CLI never logs into the GravityZone console itself.
 *   console status               /api/health + /dashboard/api/health (+ /api/diagnose/state with DIAGNOSE_TOKEN)
 *   console ping                 /api/auth/status: one live getUserInfo with the server's session (no login)
 *   console rpc <A.m> [json]     POST /api/diagnose/rpc, refused here unless the pair is on the read-only allowlist
 *                                (also when the server has DIAGNOSE_ALLOW_WRITE_RPC=true)
 *   diagnose [--stage a,b]       GET /api/diagnose: the staged checklist; login=false unless --login (then the server
 *                                may log its own client in), the websocket stage only as auth with --ws-auth, never a shell
 *   mail test --to <addr>        POST /dashboard/api/mail/test: the Status page's test mail
 */
import { isReadOnlyRpc, isRefusedRpc, readOnlyAllowlist } from '../diagnostics/security.js';
import { ALLOWED_KINDS, ALLOWED_SERVICES } from '../diagnostics/payloads.js';
import { ALL_STAGES } from '../diagnostics/stages.js';
import { isPlainEmail } from '../notify/mailer.js';
import { CliError, emit, flag, has, jsonArg, UsageError, type Handler } from './common.js';
import { fact, findings, heading, line, paint, plain, table, worst, type Finding } from './output.js';
import { describeTarget, diagnoseHeaders, getJson, httpError, request, serverTarget } from './server.js';

interface StateFinding { code: string; severity: string; title: string; detail?: string; remediation?: string }

const sevOf = (s: string): Finding['severity'] => (s === 'critical' ? 'error' : s === 'warning' ? 'warn' : s === 'ok' ? 'ok' : 'info');

const consoleStatus: Handler = async (a, io, o, json, ctx) => {
  const t = serverTarget(a, ctx.env);
  const api = (await getJson(t, '/api/health')) as { status?: string; version?: string; services?: { authentication?: { connected?: boolean; lastError?: string | null } } };
  let dash: { level?: string; items?: Array<{ level: string; reason: string }>; checkedAt?: string } | { error: string };
  try { dash = (await getJson(t, '/dashboard/api/health')) as typeof dash; } catch (e) { dash = { error: (e as Error).message }; }
  type State = { headline?: string; findings?: StateFinding[]; recentErrors?: Array<{ ts: string; level: string; msg: string }> };
  let state: State | { error: string } | null = null as State | { error: string } | null;
  if (ctx.env.ALLOW_DIAGNOSE === 'true' && (ctx.env.DIAGNOSE_TOKEN ?? '').trim()) {
    try { state = (await getJson(t, '/api/diagnose/state', diagnoseHeaders(t, ctx.env), 15_000)) as State; } catch (e) { state = { error: (e as Error).message }; }
  }
  const auth = api.services?.authentication;
  fact(o, 'server', `${describeTarget(t)} · ${api.status ?? '?'} · version ${api.version ?? '?'}`);
  fact(o, 'session', auth?.connected ? 'connected' : `not connected${auth?.lastError ? ` · last error: ${auth.lastError}` : ''}`);
  if ('error' in dash) fact(o, 'dashboard', dash.error);
  else { fact(o, 'dashboard', dash.level ?? '?'); for (const i of dash.items ?? []) line(o, `  ${paint(o, i.level === 'critical' ? 'red' : 'yellow', i.level.toUpperCase().padEnd(8))} ${plain(i.reason)}`); }
  const fs: Finding[] = [];
  if (state === null) line(o, paint(o, 'gray', 'diagnose state: not read (needs ALLOW_DIAGNOSE=true and DIAGNOSE_TOKEN)'));
  else if ('error' in state) fact(o, 'diagnose', state.error);
  else {
    line(o);
    heading(o, `diagnose state: ${plain(state.headline ?? '')}`);
    for (const x of state.findings ?? []) fs.push({ id: x.code, severity: sevOf(x.severity), title: x.title, ...(x.detail ? { detail: x.detail } : {}), ...(x.remediation ? { fix: x.remediation } : {}) });
    findings(o, fs, { hideOk: true });
    if (state.recentErrors?.length) { line(o); heading(o, 'recent warn/error lines (redacted by the server)'); for (const l of state.recentErrors.slice(0, 15)) line(o, `${l.ts} ${l.level.toUpperCase().padEnd(5)} ${plain(l.msg)}`); }
  }
  emit(io, o, json, { server: describeTarget(t), health: api, dashboard: dash, state }, ctx);
  const dashCritical = !('error' in dash) && dash.level === 'critical';
  return auth?.connected && !dashCritical && worst(fs) !== 'error' ? 0 : 1;
};

const consolePing: Handler = async (a, io, o, json, ctx) => {
  const t = serverTarget(a, ctx.env);
  const r = (await getJson(t, '/api/auth/status', {}, 30_000)) as { authenticated?: boolean; state?: string; probeError?: string; session?: Record<string, boolean>; lastAuthError?: string | null; sessionTimeout?: number };
  fact(o, 'state', `${r.state ?? '?'}${r.state === 'pending2fa' ? ' (session stuck at the 2FA step)' : r.state === 'none' ? ' (no console session)' : ''}`);
  if (r.probeError) fact(o, 'probe error', r.probeError);
  if (r.session) fact(o, 'session', Object.entries(r.session).map(([k, x]) => `${k} ${x ? 'present' : 'absent'}`).join(' · '));
  if (r.sessionTimeout) fact(o, 'timeout', `${r.sessionTimeout} min`);
  if (r.lastAuthError) fact(o, 'last error', r.lastAuthError);
  if (r.state !== 'ok') line(o, paint(o, 'yellow', 'The server logs in by itself on the next console request, or use "Retry login & start jobs" on the admin setup page.'));
  emit(io, o, json, r, ctx);
  return r.state === 'ok' ? 0 : 1;
};

const consoleRpc: Handler = async (a, io, o, json, ctx) => {
  const spec = a.cmd[2];
  const m = spec ? /^([A-Za-z][A-Za-z0-9_]{0,63})\.([A-Za-z][A-Za-z0-9_]{0,63})$/.exec(spec) : null;
  if (!m) throw new UsageError('console rpc <Action.method> [json-data] [--service CCORE|CEPS|CloudEndpoints|Integration] [--kind model|system]');
  const [, action, method] = m;
  if (isRefusedRpc(action, method) || !isReadOnlyRpc(action, method)) {
    const al = readOnlyAllowlist();
    throw new CliError(`${action}.${method} is not on the read-only allowlist: the CLI sends reads only (allowed: ${al.methods.join(', ')} on any action, plus the diagnose stage pairs). Changes go through the dashboard.`);
  }
  const service = flag(a, 'service') ?? 'CCORE';
  const kind = flag(a, 'kind') ?? 'model';
  if (!(ALLOWED_SERVICES as readonly string[]).includes(service)) throw new UsageError(`--service is one of ${ALLOWED_SERVICES.join(', ')}`);
  if (!(ALLOWED_KINDS as readonly string[]).includes(kind)) throw new UsageError(`--kind is one of ${ALLOWED_KINDS.join(', ')}`);
  const data = jsonArg(a.cmd[3], '{"page":1,"limit":5}');
  const t = serverTarget(a, ctx.env);
  const r = await request(t, '/api/diagnose/rpc', { method: 'POST', headers: diagnoseHeaders(t, ctx.env), body: { service, kind, action, method, data, ensureSession: false }, timeoutMs: 45_000 });
  if (r.status >= 400) throw httpError(r, '/api/diagnose/rpc');
  // ensureSession: false: the server uses its current session as it is and never logs in for this call
  const b = (r.body ?? {}) as { success?: boolean; ms?: number; session?: unknown; classification?: { kind?: string }; response?: { status?: number; body?: unknown }; error?: string };
  fact(o, 'call', `${service}/${kind} ${action}.${method}`);
  fact(o, 'result', `${b.classification?.kind ?? '?'} · HTTP ${b.response?.status ?? '-'} · ${b.ms ?? '?'} ms`);
  if (b.error) fact(o, 'error', b.error);
  line(o);
  for (const l of JSON.stringify(b.response?.body ?? null, null, 2).split('\n')) line(o, plain(l));
  emit(io, o, json, b, ctx);
  return b.success ? 0 : 1;
};

export const consoleCmd: Handler = async (a, io, o, json, ctx) => {
  const sub = a.cmd[1];
  if (sub === 'status') return consoleStatus(a, io, o, json, ctx);
  if (sub === 'ping') return consolePing(a, io, o, json, ctx);
  if (sub === 'rpc') return consoleRpc(a, io, o, json, ctx);
  throw new UsageError('console status | console ping | console rpc <Action.method> [json]');
};

// ------------------------------------------------------------------ diagnose

interface Stage { id: string; status: string; ms?: number; hint?: string; observed?: unknown }

export const diagnose: Handler = async (a, io, o, json, ctx) => {
  for (const x of ['shell', 'endpoint']) if (has(a, x)) throw new UsageError(`--${x} is not offered: a shell probe opens a real remote shell on an endpoint; use POST /api/diagnose/ws (DIAGNOSE.md) when you mean it`);
  const ids = ALL_STAGES.map(s => s.id);
  const q = new URLSearchParams();
  const stages = flag(a, 'stage')?.split(',').map(s => s.trim()).filter(Boolean);
  const bad = stages?.filter(s => !ids.includes(s)) ?? [];
  if (bad.length) throw new UsageError(`unknown stage ${bad.join(', ')}: one of ${ids.join(', ')}`);
  if (stages?.length) q.set('only', stages.join(','));
  if (!has(a, 'login')) q.set('login', 'false');
  if (has(a, 'ws-auth')) q.set('ws', 'auth');
  else if (!stages?.includes('ws_handshake')) q.set('skip', 'ws_handshake');
  const host = flag(a, 'host');
  if (host) q.set('host', host);
  const incident = flag(a, 'incident');
  if (incident) { if (!/^(auto|[0-9a-f]{24})$/i.test(incident)) throw new UsageError('--incident is auto or a 24-hex incident id'); q.set('incident', incident); }
  const t = serverTarget(a, ctx.env);
  const r = await request(t, `/api/diagnose?${q.toString()}`, { headers: diagnoseHeaders(t, ctx.env), timeoutMs: 120_000 });
  if (r.status >= 400) throw httpError(r, '/api/diagnose');
  const b = (r.body ?? {}) as { summary?: { pass?: number; fail?: number; skip?: number; failed?: string[] }; stages?: Stage[]; warnings?: string[] };
  table(o, ['stage', 'status', 'ms', 'hint'], (b.stages ?? []).map(s => [s.id, s.status, s.ms ?? '', s.hint ?? '']));
  line(o);
  line(o, `${paint(o, b.summary?.fail ? 'red' : 'green', `pass ${b.summary?.pass ?? 0} · fail ${b.summary?.fail ?? 0} · skip ${b.summary?.skip ?? 0}`)}${b.warnings?.length ? `  warnings: ${b.warnings.join('; ')}` : ''}`);
  if (!has(a, 'login')) line(o, paint(o, 'gray', 'login=false: stages that need a session are skipped unless the server already has one (--login lets it log its own client in)'));
  emit(io, o, json, b, ctx);
  return b.summary?.fail ? 1 : 0;
};

// ------------------------------------------------------------------ mail

export const mail: Handler = async (a, io, o, json, ctx) => {
  if (a.cmd[1] !== 'test') throw new UsageError('mail test --to <address>');
  const to = (flag(a, 'to') ?? '').trim();
  if (!to) throw new UsageError('mail test needs --to <address> (a loopback call has no X-Authentik-Email to fall back on)');
  if (!isPlainEmail(to)) throw new UsageError('--to takes one plain address such as name@example.org');
  const t = serverTarget(a, ctx.env);
  const r = await request(t, '/dashboard/api/mail/test', { method: 'POST', body: { to }, timeoutMs: 120_000 });
  const b = (r.body ?? {}) as { ok?: boolean; error?: string; code?: string; hint?: string | null; durationMs?: number; response?: string; from?: string; notificationsOn?: boolean };
  if (r.status >= 400 && r.status !== 502) throw httpError(r, '/dashboard/api/mail/test');
  fact(o, 'result', b.ok ? `accepted by the relay in ${b.durationMs ?? '?'} ms` : `FAILED${b.code ? ` [${b.code}]` : ''}: ${b.error ?? `HTTP ${r.status}`}`);
  if (b.response) fact(o, 'relay said', b.response);
  if (b.hint) fact(o, 'hint', b.hint);
  if (b.from) fact(o, 'from', b.from);
  fact(o, 'notifications', b.notificationsOn ? 'on' : 'off (MAIL_ENABLED=false or no SMTP_SERVER)');
  emit(io, o, json, { status: r.status, ...b }, ctx);
  return b.ok ? 0 : 1;
};
