/**
 * The `api_key` connectivity step: can this server use the GravityZone Public API key the
 * hostname index (src/inventory/public-api-source.ts) runs on?
 *
 *   reach   direct: DNS → TCP → TLS (trust judged like the console's) to the API host;
 *           proxied (HTTP(S)_PROXY applies, host not in NO_PROXY): TCP to the proxy, the
 *           TLS/HTTP part is proven by the call below through the CONNECT tunnel
 *   call    general.getApiKeyDetails (cheapest authenticated read): HTTP status, enabled
 *           APIs, scope names the answer carries, round-trip ms
 *
 * 401 → the key is wrong/revoked; 403 → the key lacks the API; no `network` in enabledApis →
 * warn (the inventory needs the Network API). One step, sub-results as evidence. Shared by
 * the connectivity chain (appended when a key is configured / posted) and POST
 * /setup/api/apikey. The key itself is a secret of the run's Redactor.
 */
import net from 'net';
import { PublicApiClient, PublicApiError, publicApiHint, nodeApiTransport, type ApiTransport } from '../inventory/public-api-client.js';
import { errMsg, networkHint, CA_FIX } from './hints.js';
import type { ApiKeyPlan } from './plan.js';
import { proxyFor } from './proxy.js';
import type { DiagEvidence, DiagStep, DiagStepStatus } from './types.js';

export const API_KEY_STEP_LABEL = 'Public API key';
export const API_KEY_STEP_BUDGET_MS = 25_000;

/** The primitives the step needs (the runner's DiagDeps satisfy them). */
export interface ApiKeyDeps {
  lookup(host: string): Promise<Array<{ address: string; family: number }>>;
  tcpConnect(o: { host: string; port: number; signal: AbortSignal }): Promise<void>;
  tlsProbe(o: { host: string; port: number; servername: string | null; signal: AbortSignal }): Promise<{
    authorized: boolean; authorizationError: string | null; hostnameError: string | null; issuer: string | null; validTo: string | null; subjectCN: string | null;
  }>;
  apiTransport?: ApiTransport;
  env: NodeJS.ProcessEnv;
  now(): number;
}

const CLOUD_HOST = /(^|\.)gravityzone\.bitdefender\.com$/i;

function scalar(o: Record<string, unknown>): DiagEvidence {
  const out: DiagEvidence = {};
  for (const [k, v] of Object.entries(o)) {
    if (v === undefined) continue;
    out[k] = v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' ? v : JSON.stringify(v).slice(0, 300);
  }
  return out;
}

function withTimeout<T>(p: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason instanceof Error ? signal.reason : new Error('aborted'));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason instanceof Error ? signal.reason : new Error('aborted'));
    signal.addEventListener('abort', onAbort, { once: true });
    p.then(v => { signal.removeEventListener('abort', onAbort); resolve(v); }, (e: unknown) => { signal.removeEventListener('abort', onAbort); reject(e instanceof Error ? e : new Error(String(e))); });
  });
}

/** Scope names the getApiKeyDetails answer may carry (documented: enabledApis; the rest defensively). */
function scopeEvidence(r: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of ['companyName', 'company', 'companyId', 'name', 'keyName', 'userName', 'user', 'createdAt', 'created', 'expiresAt']) {
    const v = r[k];
    if (typeof v === 'string' || typeof v === 'number') out[k] = v;
    else if (v && typeof v === 'object' && typeof (v as Record<string, unknown>).name === 'string') out[k] = (v as Record<string, unknown>).name;
  }
  const other = Object.keys(r).filter(k => k !== 'enabledApis' && !(k in out));
  if (other.length) out.otherKeys = other.slice(0, 12).join(', ');
  return out;
}

/** Run the api_key step once (bounded by budgetMs and the caller's signal). Never throws. */
export async function runApiKeyStep(plan: ApiKeyPlan, deps: ApiKeyDeps, opts: { signal?: AbortSignal; budgetMs?: number } = {}): Promise<DiagStep> {
  const t0 = deps.now();
  const base = { key: 'api_key' as const, label: API_KEY_STEP_LABEL };
  const vars = Object.fromEntries(plan.vars.map(k => [k.key, k.set ? `set (${k.source})` : 'unset']));
  if (!plan.config) {
    return {
      ...base, status: 'fail', durationMs: deps.now() - t0,
      detail: `not usable: ${plan.problem ?? 'not configured'}`,
      evidence: scalar({ source: plan.source, ...vars }),
      hint: 'Set BITDEFENDER_API_KEY (plain value, a Swarm secret of that name, or a secret file path under /run/secrets) and BITDEFENDER_API_URL (https://cloudgz.gravityzone.bitdefender.com or the on-prem console origin), then restart.',
    };
  }
  const cfg = plan.config;
  const u = new URL(cfg.baseUrl);
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const port = u.port ? Number(u.port) : 443;
  const proxy = proxyFor(cfg.baseUrl, deps.env);
  const ctl = new AbortController();
  const budget = Math.max(1, opts.budgetMs ?? API_KEY_STEP_BUDGET_MS);
  const timer = setTimeout(() => { const e = new Error(`timed out after ${budget} ms`); e.name = 'TimeoutError'; ctl.abort(e); }, budget);
  const onOuter = () => ctl.abort(opts.signal?.reason instanceof Error ? opts.signal.reason : new Error('aborted'));
  if (opts.signal?.aborted) onOuter(); else opts.signal?.addEventListener('abort', onOuter, { once: true });
  const signal = ctl.signal;
  const ev: Record<string, unknown> = {
    source: plan.source, endpoint: cfg.baseUrl, ...vars, tlsVerify: !cfg.tlsInsecure,
    proxyMode: proxy.mode, proxy: proxy.proxy, bypassedBy: proxy.bypassedBy,
  };
  const notes: string[] = [...plan.warnings];
  let status: DiagStepStatus = 'ok';
  const fail = (detail: string, hint: string): DiagStep => ({ ...base, status: 'fail', durationMs: deps.now() - t0, detail, evidence: scalar(ev), hint });
  try {
    // ---- reach
    if (proxy.mode === 'proxy' && proxy.proxy) {
      const pu = new URL(proxy.proxy);
      const pPort = pu.port ? Number(pu.port) : pu.protocol === 'https:' ? 443 : 80;
      const s = deps.now();
      try {
        await withTimeout(deps.tcpConnect({ host: pu.hostname, port: pPort, signal }), signal);
      } catch (e) {
        ev.proxyTcpError = errMsg(e);
        return fail(`proxy ${pu.host} unreachable: ${errMsg(e)}`, `The API host goes through ${proxy.proxyVar} (${proxy.proxy}) but the proxy does not accept connections. ${networkHint((e as NodeJS.ErrnoException)?.code, errMsg(e))}`);
      }
      ev.proxyTcpMs = deps.now() - s;
      const consoleHost = plan.consoleUrl ? new URL(plan.consoleUrl).hostname : null;
      if (consoleHost && consoleHost === host) notes.push(`${host} is the console host but is not in NO_PROXY: API calls go through ${proxy.proxy}. An internal console usually belongs in NO_PROXY.`);
    } else {
      let address = host;
      if (!net.isIP(host)) {
        const s = deps.now();
        try {
          const addrs = await withTimeout(deps.lookup(host), signal);
          if (!addrs.length) throw new Error(`${host} resolved to no address`);
          address = addrs[0].address;
          ev.addresses = addrs.map(a => a.address).slice(0, 4).join(', ');
        } catch (e) {
          ev.dnsError = errMsg(e);
          const hint = networkHint((e as NodeJS.ErrnoException)?.code ?? 'ENOTFOUND', errMsg(e));
          return fail(`DNS ${host}: ${errMsg(e)}`, proxy.mode === 'bypassed' && CLOUD_HOST.test(host) ? `${hint} The cloud API host is in NO_PROXY (${proxy.bypassedBy}): without the proxy it may not resolve; remove it from NO_PROXY.` : hint);
        }
        ev.dnsMs = deps.now() - s;
      }
      let s = deps.now();
      try {
        await withTimeout(deps.tcpConnect({ host: address, port, signal }), signal);
      } catch (e) {
        ev.tcpError = errMsg(e);
        const hint = networkHint((e as NodeJS.ErrnoException)?.code, errMsg(e));
        return fail(`TCP ${address}:${port}: ${errMsg(e)}`, CLOUD_HOST.test(host) && proxy.mode !== 'proxy' ? `${hint} The cloud API is on the internet: set HTTPS_PROXY (and keep the host out of NO_PROXY) if this server has no direct internet access.` : hint);
      }
      ev.tcpMs = deps.now() - s;
      s = deps.now();
      try {
        const peer = await withTimeout(deps.tlsProbe({ host, port, servername: net.isIP(host) ? null : host, signal }), signal);
        Object.assign(ev, { tlsMs: deps.now() - s, tlsAuthorized: peer.authorized, tlsIssuer: peer.issuer, tlsSubject: peer.subjectCN, tlsValidTo: peer.validTo, tlsError: peer.authorizationError ?? peer.hostnameError });
        if (!peer.authorized || peer.hostnameError) {
          const problem = peer.hostnameError ? `hostname mismatch (${peer.hostnameError})` : `untrusted chain (${peer.authorizationError ?? 'unverified'})`;
          if (!cfg.tlsInsecure) return fail(`TLS ${host}: ${problem}`, `The API host's certificate does not verify. ${CA_FIX}`);
          status = 'warn';
          notes.push(`TLS ${problem}, accepted because TLS verification is off.`);
        }
      } catch (e) {
        ev.tlsError = errMsg(e);
        return fail(`TLS ${host}: ${errMsg(e)}`, networkHint((e as NodeJS.ErrnoException)?.code, errMsg(e)));
      }
    }

    // ---- getApiKeyDetails
    const client = new PublicApiClient(cfg, { transport: deps.apiTransport ?? nodeApiTransport, env: deps.env, minIntervalMs: 0, maxRetries: 0, sleep: async () => undefined, log: () => undefined });
    const s = deps.now();
    let result: Record<string, unknown>;
    try {
      const r = await withTimeout(client.getApiKeyDetails(signal), signal);
      result = r && typeof r === 'object' ? r as Record<string, unknown> : {};
    } catch (e) {
      ev.callMs = deps.now() - s;
      if (e instanceof PublicApiError) {
        Object.assign(ev, { httpStatus: e.status || null, rpcCode: e.code });
        const what = e.status === 401 ? 'key rejected (HTTP 401)' : e.status === 403 ? 'API not enabled for the key (HTTP 403)' : e.message;
        return fail(`getApiKeyDetails: ${what}`, publicApiHint(e));
      }
      return fail(`getApiKeyDetails: ${errMsg(e)}`, publicApiHint(e));
    }
    const apis = Array.isArray(result.enabledApis) ? result.enabledApis.filter((a): a is string => typeof a === 'string') : [];
    const networkEnabled = apis.some(a => a.toLowerCase() === 'network');
    Object.assign(ev, { httpStatus: 200, callMs: deps.now() - s, enabledApis: apis.join(', ') || null, networkApi: networkEnabled, ...scopeEvidence(result) });
    if (!networkEnabled) {
      return fail(`key accepted, but the Network API is not enabled (enabled: ${apis.join(', ') || 'none listed'})`, 'The hostname index needs the Network API (getEndpointsList / getNetworkInventoryItems / getManagedEndpointDetails): enable it on the key in Control Center → My Account → API keys.');
    }
    if (proxy.mode === 'bypassed' && CLOUD_HOST.test(host)) notes.push(`The cloud API host is reached directly (NO_PROXY ${proxy.bypassedBy}).`);
    if (notes.length && status === 'ok') status = 'warn';
    const via = proxy.mode === 'proxy' ? `via ${proxy.proxy}` : 'direct';
    return {
      ...base, status, durationMs: deps.now() - t0,
      detail: `${host} ${via} · key accepted · APIs: ${apis.join(', ')} · ${Number(ev.callMs)} ms`,
      evidence: scalar(ev),
      ...(notes.length ? { hint: notes.join(' ') } : {}),
    };
  } catch (e) {
    return fail(`${errMsg(e)}`, /timed out/.test(errMsg(e)) ? 'The API did not answer in time: firewall/proxy between this server and the API host?' : publicApiHint(e));
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener('abort', onOuter);
  }
}
