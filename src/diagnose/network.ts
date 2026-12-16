/**
 * Firewall check (GET /dashboard/api/network, Status page): which GravityZone destinations can this container
 * open, and the firewall request text for the ones it cannot.
 *
 * Targets come from the running configuration plus two ANONYMOUS console RPCs (no login):
 *
 *   console     BITDEFENDER_BASE_URL
 *   sso         SecurityManager.getSsoDomain (string or {domain, subdomain}, parsed like EDRClient)
 *   websocket   getProductInfo.microservicesUrl, else BITDEFENDER_WS_URL (resolveWsUrls)
 *   api         BITDEFENDER_API_URL / ENRICHER_BITDEFENDER_URL (when set)
 *   proxy       HTTPS_PROXY / https_proxy (TCP only)
 *
 * Each target: DNS → TCP (direct, 5 s) → TLS → GET /, all targets in parallel, the whole run
 * capped (default 8 s). The console client connects DIRECTLY whatever HTTP(S)_PROXY says, so the
 * console / SSO / websocket hosts are always checked direct; the Public API client honours
 * HTTPS_PROXY / NO_PROXY, so a proxied API host is reported as reached through the proxy.
 *
 * Verdicts: reachable · blocked (connect timed out = silent drop, or no route) · refused
 * (ECONNREFUSED / RST) · dns-failed · tls-error (TCP opens, the handshake does not) · unknown.
 * Same network primitives as the connectivity chain (DiagDeps), so tests drive it with fakes.
 */
import net from 'net';
import { resolveWsUrls } from '../diagnostics/payloads.js';
import { BROWSER_UA, CookieJar, rpcCall } from '../diagnostics/transport.js';
import { normalizeApiUrl, URL_VARS } from '../inventory/public-api-client.js';
import { errMsg } from './hints.js';
import { parseBaseUrl, parseWsUrl } from './plan.js';
import { proxyFor, stripProxyUserinfo } from './proxy.js';
import { hostPort, raceAbort, type DiagDeps } from './runner.js';

export const NETWORK_TOTAL_CAP_MS = 8000;
export const NETWORK_TCP_TIMEOUT_MS = 5000;
/** Budget of the anonymous discovery RPCs (getSsoDomain, getProductInfo). */
export const NETWORK_DISCOVERY_MS = 3000;

export type NetworkStatus = 'reachable' | 'blocked' | 'refused' | 'dns-failed' | 'tls-error' | 'unknown';
export type NetworkTargetKey = 'console' | 'sso' | 'websocket' | 'api' | 'proxy';

export interface NetworkTargetSpec {
  key: NetworkTargetKey;
  label: string;
  host: string;
  port: number;
  purpose: string;
  /** Where the host came from (env variable or RPC). */
  source: string;
  /** TCP only (the proxy). */
  tcpOnly?: boolean;
  /** Reached through this proxy (scheme://host:port), not directly. */
  viaProxy?: string | null;
}

export interface NetworkTargetResult {
  key: NetworkTargetKey;
  label: string;
  host: string;
  port: number;
  purpose: string;
  source: string;
  via: 'direct' | 'proxy';
  status: NetworkStatus;
  addresses: string[];
  tcpMs: number | null;
  tlsAuthorized: boolean | null;
  httpStatus: number | null;
  server: string | null;
  error: string | null;
  hint: string | null;
}

export interface NetworkReport {
  generatedAt: string;
  sourceNode: string;
  durationMs: number;
  targets: NetworkTargetResult[];
  unreachable: number;
  /** Discovery problems (an RPC that did not answer, a variable that does not parse). */
  notes: string[];
  ticket: string;
}

/**
 * getSsoDomain result → lower-case `host[:port]`, or null (EDRClient's parsing: a string, or
 * {domain}; the client posts to https://<domain>). Anything but a bare host[:port] is null.
 */
export function ssoHostOf(result: unknown): string | null {
  const v = typeof result === 'string' ? result
    : result && typeof result === 'object' && typeof (result as { domain?: unknown }).domain === 'string' ? (result as { domain: string }).domain : '';
  const h = v.trim().toLowerCase();
  if (!h || /[/?#@\\\s]/.test(h)) return null;
  try {
    const u = new URL(`https://${h}`);
    return u.host || null;
  } catch {
    return null;
  }
}

const TIMEOUT_CODES = new Set(['ETIMEDOUT']);
const UNREACH_CODES = new Set(['EHOSTUNREACH', 'ENETUNREACH']);
const REFUSED_CODES = new Set(['ECONNREFUSED', 'ECONNRESET', 'EPIPE']);
const DNS_CODES = new Set(['ENOTFOUND', 'EAI_AGAIN', 'EAI_FAIL', 'EAI_NODATA', 'ENODATA']);

const codeOf = (e: unknown): string | undefined => (e as NodeJS.ErrnoException | undefined)?.code;
const isTimeout = (e: unknown): boolean => (e as Error | undefined)?.name === 'TimeoutError' || TIMEOUT_CODES.has(codeOf(e) ?? '') || /timed? ?out/i.test(errMsg(e));

/** Verdict of a failed TCP connect. */
export function classifyTcpError(e: unknown): NetworkStatus {
  const code = codeOf(e) ?? '';
  if (isTimeout(e) || UNREACH_CODES.has(code)) return 'blocked';
  if (REFUSED_CODES.has(code)) return 'refused';
  if (DNS_CODES.has(code)) return 'dns-failed';
  return 'unknown';
}

const STATUS_HINT: Record<NetworkStatus, (t: NetworkTargetSpec) => string | null> = {
  reachable: () => null,
  blocked: t => `The connect to ${t.host}:${t.port} gets no answer (a firewall silently dropping the SYN looks exactly like this) or there is no route: ask for outbound TCP ${t.port} from the swarm node(s) to it.`,
  refused: t => `${t.host}:${t.port} actively refuses (RST): a firewall rejecting the connection, or nothing listens on that port.`,
  'dns-failed': t => `${t.host} does not resolve from the container: fix the container DNS (or the name) first; no firewall rule can be judged without an address.`,
  'tls-error': t => `TCP to ${t.host}:${t.port} opens but the TLS handshake fails: an application/SSL-inspection rule resetting the session, or not an HTTPS port.`,
  unknown: () => 'The check did not finish: see the error.',
};

function pickEnv(env: NodeJS.ProcessEnv, names: string[]): { name: string; value: string } | null {
  for (const name of names) {
    const v = env[name];
    if (typeof v === 'string' && v.trim()) return { name, value: v.trim() };
  }
  return null;
}

function linkedSignal(parent: AbortSignal, ms: number): { signal: AbortSignal; done: () => void } {
  const ctl = new AbortController();
  const timer = setTimeout(() => { const e = new Error(`timed out after ${ms} ms`); e.name = 'TimeoutError'; ctl.abort(e); }, Math.max(1, ms));
  const onParent = () => ctl.abort(parent.reason instanceof Error ? parent.reason : new Error('aborted'));
  if (parent.aborted) onParent(); else parent.addEventListener('abort', onParent, { once: true });
  // done() also aborts: whatever still runs on this signal (a losing parallel connect) is torn down.
  return { signal: ctl.signal, done: () => { clearTimeout(timer); parent.removeEventListener('abort', onParent); if (!ctl.signal.aborted) ctl.abort(new Error('finished')); } };
}

interface Discovery { ssoHost: string | null; microservicesUrl: string | null; notes: string[] }

/** Anonymous getSsoDomain + getProductInfo on the console (in parallel, bounded). */
async function discover(baseUrl: string, deps: DiagDeps, signal: AbortSignal, budgetMs: number): Promise<Discovery> {
  const jar = new CookieJar({ lang: 'en_US' });
  const tlsVerify = deps.env.BITDEFENDER_TLS_INSECURE !== 'true';
  const call = (method: string, tid: number) => raceAbort(rpcCall(deps.transport, {
    baseUrl, service: 'CCORE', kind: 'system', action: 'SecurityManager', method, tid, cookieHeader: jar.header(), timeoutMs: budgetMs, tlsVerify, direct: true,
  }), signal);
  const notes: string[] = [];
  const result = async (method: string, tid: number): Promise<unknown> => {
    try {
      const t = await call(method, tid);
      if (t.classification.kind !== 'result') { notes.push(`${method} on the console: ${t.classification.kind}${t.classification.message ? ` (${t.classification.message})` : ''}`); return undefined; }
      return (t.parsed as { result?: unknown } | undefined)?.result;
    } catch (e) {
      notes.push(`${method} on the console: ${errMsg(e)}`);
      return undefined;
    }
  };
  const [sso, pi] = await Promise.all([result('getSsoDomain', 1), result('getProductInfo', 2)]);
  const ms = pi && typeof pi === 'object' ? (pi as { microservicesUrl?: unknown }).microservicesUrl : undefined;
  return { ssoHost: ssoHostOf(sso), microservicesUrl: typeof ms === 'string' && ms ? ms : null, notes };
}

/** Check one target: DNS → TCP → TLS → HTTP GET / (TCP only for the proxy). Never throws. */
export async function checkTarget(t: NetworkTargetSpec, deps: DiagDeps, signal: AbortSignal, tcpTimeoutMs = NETWORK_TCP_TIMEOUT_MS): Promise<NetworkTargetResult> {
  const r: NetworkTargetResult = {
    key: t.key, label: t.label, host: t.host, port: t.port, purpose: t.purpose, source: t.source, via: t.viaProxy ? 'proxy' : 'direct',
    status: 'unknown', addresses: [], tcpMs: null, tlsAuthorized: null, httpStatus: null, server: null, error: null, hint: null,
  };
  const fail = (status: NetworkStatus, e: unknown, stage: string): NetworkTargetResult => {
    r.status = status;
    const code = codeOf(e);
    r.error = `${stage}: ${errMsg(e)}${code && !errMsg(e).includes(code) ? ` (${code})` : ''}`;
    r.hint = STATUS_HINT[status](t);
    return r;
  };
  // Proxied (the Public API host outside NO_PROXY): the proxy row carries the reachability.
  if (t.viaProxy) {
    const pu = hostPort(t.viaProxy);
    if (!pu) return fail('unknown', new Error('the proxy URL does not parse'), 'proxy');
    const proxied = await checkTarget({ ...t, host: pu.host, port: pu.port, tcpOnly: true, viaProxy: null }, deps, signal, tcpTimeoutMs);
    Object.assign(r, { status: proxied.status, addresses: proxied.addresses, tcpMs: proxied.tcpMs, error: proxied.error });
    r.hint = proxied.status === 'reachable'
      ? `Reached through the proxy ${t.viaProxy} (not in NO_PROXY): no direct rule needed, the proxy must allow ${t.host}:${t.port}.`
      : `Goes through the proxy ${t.viaProxy}, which is not reachable: ${proxied.hint ?? ''}`.trim();
    return r;
  }
  // ---- dns
  let address = t.host;
  if (net.isIP(t.host)) r.addresses = [t.host];
  else {
    try {
      const list = await raceAbort(deps.lookup(t.host), signal);
      if (!list.length) throw Object.assign(new Error(`${t.host} resolved to no address`), { code: 'ENODATA' });
      r.addresses = [...new Set(list.map(a => a.address))];
      address = r.addresses[0];
    } catch (e) {
      return fail(signal.aborted ? 'unknown' : 'dns-failed', e, 'dns');
    }
  }
  // ---- tcp (direct, own timeout): every resolved address (up to 4) in parallel, the first to connect wins
  const tcp = linkedSignal(signal, tcpTimeoutMs);
  const t0 = deps.now();
  const tried = r.addresses.length ? r.addresses.slice(0, 4) : [address];
  try {
    const winner = await Promise.any(tried.map(a => raceAbort(deps.tcpConnect({ host: a, port: t.port, signal: tcp.signal }), tcp.signal).then(() => a)));
    r.tcpMs = deps.now() - t0;
    if (tried.length > 1) r.addresses = [winner, ...r.addresses.filter(a => a !== winner)];
  } catch (agg) {
    const e = agg instanceof AggregateError && agg.errors.length ? agg.errors[0] : agg;
    // The run cap (not this connect's own timeout) cut it short: no firewall verdict.
    return fail(signal.aborted ? 'unknown' : classifyTcpError(e), e, 'tcp');
  } finally {
    tcp.done();
  }
  if (t.tcpOnly) { r.status = 'reachable'; return r; }
  // ---- tls (trust judged like the console client's; untrusted is reported, not a firewall verdict)
  try {
    const peer = await raceAbort(deps.tlsProbe({ host: t.host, port: t.port, servername: net.isIP(t.host) ? null : t.host, signal }), signal);
    r.tlsAuthorized = peer.authorized && !peer.hostnameError;
    if (!r.tlsAuthorized) r.hint = `Reachable, but the certificate does not verify (${peer.hostnameError ?? peer.authorizationError ?? 'unverified'}): a CA/trust matter (NODE_EXTRA_CA_CERTS), not a firewall one.`;
  } catch (e) {
    return fail(signal.aborted ? 'unknown' : 'tls-error', e, 'tls');
  }
  r.status = 'reachable';
  // ---- http GET / (any status proves reach; a failure here is detail, not a verdict)
  try {
    const res = await raceAbort(deps.transport({
      method: 'GET', url: `https://${net.isIPv6(t.host) ? `[${t.host}]` : t.host}${t.port === 443 ? '' : `:${t.port}`}/`,
      headers: { 'User-Agent': BROWSER_UA, Accept: 'text/html,*/*' }, timeoutMs: 3000, tlsVerify: false, direct: true,
    }), signal);
    r.httpStatus = res.status;
    const s = res.headers.server;
    r.server = (Array.isArray(s) ? s[0] : s) ?? null;
  } catch (e) {
    r.error = `http: ${errMsg(e)}`;
  }
  return r;
}

/** The targets of the running configuration (+ discovery notes). */
export function targetsFrom(env: NodeJS.ProcessEnv, d: Discovery | null): { targets: NetworkTargetSpec[]; notes: string[] } {
  const notes: string[] = d ? [...d.notes] : [];
  const out: NetworkTargetSpec[] = [];
  const base = parseBaseUrl(env.BITDEFENDER_BASE_URL);
  const consoleHp = base.ok ? hostPort(base.value) : null;
  if (consoleHp) out.push({ key: 'console', label: 'Console', host: consoleHp.host, port: consoleHp.port, purpose: 'GravityZone console: UI/RPC, the 2FA step of the login, device reads', source: 'BITDEFENDER_BASE_URL' });
  else notes.push(env.BITDEFENDER_BASE_URL ? `BITDEFENDER_BASE_URL: ${base.ok ? 'does not parse' : base.reason}` : 'BITDEFENDER_BASE_URL is not set: the console, SSO and websocket hosts cannot be derived');
  const ssoHp = d?.ssoHost ? hostPort(`https://${d.ssoHost}`) : null;
  if (ssoHp) out.push({ key: 'sso', label: 'SSO login host', host: ssoHp.host, port: ssoHp.port, purpose: 'SSO login host (getSsoDomain): the password step of the console login', source: 'getSsoDomain' });
  else if (consoleHp && d && !d.notes.some(n => n.startsWith('getSsoDomain'))) notes.push('getSsoDomain names no separate host: the password step runs on the console host');
  const ws = parseWsUrl(env.BITDEFENDER_WS_URL);
  const wsRaw = d?.microservicesUrl ?? (ws.ok ? ws.value ?? null : null);
  if (wsRaw) {
    try {
      const w = resolveWsUrls(wsRaw);
      const hp = hostPort(w.base);
      if (hp) out.push({ key: 'websocket', label: 'WebSocket host', host: hp.host, port: hp.port, purpose: 'Remote shell / file retrieval websocket (Socket.IO over wss)', source: d?.microservicesUrl ? 'getProductInfo.microservicesUrl' : 'BITDEFENDER_WS_URL' });
    } catch { notes.push(`the websocket URL (${d?.microservicesUrl ? 'getProductInfo.microservicesUrl' : 'BITDEFENDER_WS_URL'}) does not parse`); }
  } else if (consoleHp) notes.push('No websocket host: getProductInfo gave no microservicesUrl and BITDEFENDER_WS_URL is unset');
  const apiVar = pickEnv(env, [...URL_VARS]);
  if (apiVar) {
    const u = normalizeApiUrl(apiVar.value);
    const hp = u.ok ? hostPort(u.value) : null;
    if (u.ok && hp) {
      const p = proxyFor(u.value, env);
      out.push({ key: 'api', label: 'Public API host', host: hp.host, port: hp.port, purpose: 'GravityZone Public API (hostname index)', source: apiVar.name, viaProxy: p.mode === 'proxy' ? p.proxy : null });
    } else notes.push(`${apiVar.name}: ${u.ok ? 'does not parse' : u.reason}`);
  }
  // Same precedence as proxyFor for an https target (HTTP_PROXY is the fallback when HTTPS_PROXY is unset).
  const proxyVar = pickEnv(env, ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY']);
  if (proxyVar) {
    const stripped = stripProxyUserinfo(proxyVar.value);
    const hp = hostPort(/^[a-z]+:\/\//i.test(stripped) ? stripped : `http://${stripped}`);
    if (hp) out.push({ key: 'proxy', label: 'HTTPS proxy', host: hp.host, port: hp.port, purpose: `HTTPS proxy (${proxyVar.name}) for internet-bound calls`, source: proxyVar.name, tcpOnly: true });
    else notes.push(`${proxyVar.name} does not parse`);
  }
  // One row per destination: the same host:port named twice keeps the first row, purposes merged.
  const merged: NetworkTargetSpec[] = [];
  for (const t of out) {
    const same = merged.find(m => m.host.toLowerCase() === t.host.toLowerCase() && m.port === t.port && Boolean(m.viaProxy) === Boolean(t.viaProxy) && Boolean(m.tcpOnly) === Boolean(t.tcpOnly));
    if (same) { same.purpose = `${same.purpose}; ${t.purpose}`; same.label = `${same.label} + ${t.label}`; same.source = `${same.source}, ${t.source}`; }
    else merged.push({ ...t });
  }
  // The console client always connects directly: a console-side host outside NO_PROXY is a config trap.
  for (const t of merged) {
    if (t.key === 'api' || t.key === 'proxy') continue;
    const p = proxyFor(`https://${t.host}:${t.port}/`, env);
    if (p.mode === 'proxy') notes.push(`${t.host} is not in NO_PROXY: the console client connects directly anyway (checked direct), but anything honouring ${p.proxyVar} would send it to ${p.proxy}; add it to NO_PROXY.`);
  }
  return { targets: merged, notes };
}

const TICKET_VERDICT: Record<NetworkStatus, string> = {
  reachable: 'already allowed, keep',
  blocked: 'NEW, currently dropped',
  refused: 'NEW, currently rejected (connection refused/reset)',
  'dns-failed': 'name does not resolve from the container (DNS fix needed first)',
  'tls-error': 'TCP open but the TLS handshake fails: check application/SSL-inspection rules',
  unknown: 'could not be verified',
};

/** Plain-text firewall request listing EVERY target (no secrets: hosts, IPs, ports, purposes only). */
export function buildTicket(targets: NetworkTargetResult[], sourceNode: string, generatedAt: string): string {
  const lines: string[] = [];
  const toOpen = targets.filter(t => t.status !== 'reachable');
  lines.push('Firewall request: BitDefender Helper tool (bdhelper service) to Bitdefender GravityZone');
  lines.push('');
  const otherPorts = [...new Set(targets.filter(t => t.via === 'direct' && t.port !== 443).map(t => t.port))];
  lines.push(`Please allow outbound TCP 443 from the swarm node(s) hosting the bdhelper service to the destinations below${otherPorts.length ? ` (TCP ${otherPorts.join(', ')} where listed)` : ''}.`);
  lines.push(`Checked from inside the container on ${sourceNode} at ${generatedAt}.`);
  lines.push('');
  if (!targets.length) lines.push('(no destination could be derived from the running configuration)');
  targets.forEach((t, i) => {
    const ips = t.addresses.length ? t.addresses.join(', ') : 'unresolved';
    const verdict = t.via === 'proxy'
      ? (t.status === 'reachable' ? 'reached through the HTTPS proxy, no direct rule needed (keep the proxy rule)' : `through the HTTPS proxy, proxy ${TICKET_VERDICT[t.status]}`)
      : TICKET_VERDICT[t.status];
    const why = t.status === 'reachable' ? '' : t.error ? ` [${t.error.slice(0, 160)}]` : '';
    lines.push(`${i + 1}. ${t.host} (${t.via === 'proxy' ? 'via proxy' : ips}) TCP ${t.port}: ${t.purpose}`);
    lines.push(`   -> ${verdict}${why}`);
  });
  lines.push('');
  // A proxied row is reached through the proxy: its own row (the proxy) carries the rule.
  const newRules = toOpen.filter(t => t.via === 'direct' && (t.status === 'blocked' || t.status === 'refused'));
  lines.push(newRules.length
    ? `To open: ${newRules.map(t => `${t.host}${t.addresses[0] ? ` (${t.addresses[0]})` : ''}:${t.port}`).join(', ')}.`
    : toOpen.length ? 'No dropped destination; the remaining issues are DNS/TLS/unknown (see above).' : 'All destinations are already reachable: nothing to open.');
  return lines.join('\n');
}

export interface RunNetworkOptions {
  hostname: string;
  signal?: AbortSignal;
  totalCapMs?: number;
  tcpTimeoutMs?: number;
  discoveryMs?: number;
}

/** Discover the targets and check them all in parallel within the cap. Never throws. */
export async function runNetworkCheck(deps: DiagDeps, o: RunNetworkOptions): Promise<NetworkReport> {
  const started = deps.now();
  const cap = o.totalCapMs ?? NETWORK_TOTAL_CAP_MS;
  const run = linkedSignal(o.signal ?? new AbortController().signal, cap);
  try {
    const base = parseBaseUrl(deps.env.BITDEFENDER_BASE_URL);
    const pre = targetsFrom(deps.env, null).targets;
    // The env-derived targets start at once; discovery runs beside them.
    const checks = new Map<string, Promise<NetworkTargetResult>>();
    const keyOf = (t: NetworkTargetSpec) => `${t.host.toLowerCase()}:${t.port}:${t.viaProxy ? 'p' : ''}${t.tcpOnly ? 't' : ''}`;
    const start = (t: NetworkTargetSpec) => {
      const k = keyOf(t);
      if (!checks.has(k)) checks.set(k, checkTarget(t, deps, run.signal, Math.min(o.tcpTimeoutMs ?? NETWORK_TCP_TIMEOUT_MS, cap)));
      return checks.get(k) as Promise<NetworkTargetResult>;
    };
    for (const t of pre) start(t);
    const d = base.ok ? await discover(base.value, deps, run.signal, Math.min(o.discoveryMs ?? NETWORK_DISCOVERY_MS, cap)) : null;
    const { targets, notes } = targetsFrom(deps.env, d);
    const results = await Promise.all(targets.map(async t => ({ ...(await start(t)), key: t.key, label: t.label, purpose: t.purpose, source: t.source })));
    if (run.signal.aborted && o.signal?.aborted) notes.push('aborted');
    const generatedAt = new Date(deps.now()).toISOString();
    return {
      generatedAt,
      sourceNode: o.hostname,
      durationMs: deps.now() - started,
      targets: results,
      unreachable: results.filter(r => r.status !== 'reachable').length,
      notes,
      ticket: buildTicket(results, o.hostname, generatedAt),
    };
  } finally {
    run.done();
  }
}
