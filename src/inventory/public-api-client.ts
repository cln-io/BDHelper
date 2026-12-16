/**
 * GravityZone Public API client (READ-ONLY), the documented JSON-RPC 2.0 API behind an API
 * key: `POST https://<host>/api/v1.0/jsonrpc/<area>`, HTTP Basic with the API key as the
 * user name and an empty password, body `{jsonrpc:'2.0', method, params, id}`.
 *
 * Independent of the console web session: no login, no cookies, no 2FA. Used by the
 * hostname index (./public-api-source.ts) and the `api_key` connectivity step.
 *
 * Configuration (each variable also accepts an ENRICHER_* alias, so one Swarm secret can serve
 * several services; plain value or /run/secrets/<NAME> via src/server/secret-env.ts):
 *   BITDEFENDER_API_URL      (alias ENRICHER_BITDEFENDER_URL)      console/API origin; a trailing
 *                            `/api` is accepted and stripped. Unset → BITDEFENDER_BASE_URL.
 *   BITDEFENDER_API_KEY      (alias ENRICHER_BITDEFENDER_API_KEY)  the key; a value that is a
 *                            path under /run/secrets is read from that file.
 *   BITDEFENDER_TLS_INSECURE (alias ENRICHER_BITDEFENDER_INSECURE_TLS) as for the console.
 *   BITDEFENDER_API_TIMEOUT_MS  per-request timeout (default 30000).
 *
 * Transport: unlike the console client (always direct), the API host may be internet-facing
 * (cloudgz.gravityzone.bitdefender.com), so the proxy is decided PER HOST with the same
 * HTTP(S)_PROXY / NO_PROXY rules the diagnosis uses (src/diagnose/proxy.ts): a proxied
 * host is reached through an HTTP CONNECT tunnel, a NO_PROXY host directly. TLS trust is
 * Node's roots + NODE_EXTRA_CA_CERTS.
 *
 * Rate limiting: GravityZone allows ~10 requests/s per key. Requests are spaced by at least
 * MIN_INTERVAL_MS; a 429 / 5xx / network error is retried with backoff (Retry-After honoured).
 */
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import https from 'https';
import path from 'path';
import tls from 'tls';
import type net from 'net';
import { proxyFor } from '../diagnose/proxy.js';

export interface PublicApiConfig {
  /** Origin without `/api` (https://host[:port]). */
  baseUrl: string;
  apiKey: string;
  tlsInsecure: boolean;
  timeoutMs: number;
}

/** Which variable supplied each setting (names only; for /setup and the config step). */
export interface PublicApiConfigSource {
  url: string | null;
  apiKey: string | null;
  /** The key was read from a file named by the variable's value (a secret path). */
  apiKeyFromPath: boolean;
}

export const URL_VARS = ['BITDEFENDER_API_URL', 'ENRICHER_BITDEFENDER_URL'] as const;
export const KEY_VARS = ['BITDEFENDER_API_KEY', 'ENRICHER_BITDEFENDER_API_KEY'] as const;
export const TLS_INSECURE_VARS = ['BITDEFENDER_TLS_INSECURE', 'ENRICHER_BITDEFENDER_INSECURE_TLS'] as const;

export const DEFAULT_TIMEOUT_MS = 30_000;
/** ≤ 10 requests/s per key (documented GravityZone limit). */
export const MIN_INTERVAL_MS = 100;
const MAX_RETRIES = 3;
const BACKOFF_BASE_MS = 1000;
const BACKOFF_MAX_MS = 15_000;

function firstSet(env: NodeJS.ProcessEnv, names: readonly string[]): { name: string; value: string } | null {
  for (const name of names) {
    const v = env[name];
    if (typeof v === 'string' && v.trim()) return { name, value: v.trim() };
  }
  return null;
}

function truthy(v: string | undefined): boolean {
  return /^(1|true|yes|on)$/i.test((v ?? '').trim());
}

/**
 * `https://host[:port]` from a URL the operator may have copied from Control Center
 * ("API access URL" is `https://host/api`): trailing slashes and `/api` are stripped.
 */
export function normalizeApiUrl(raw: string): { ok: true; value: string } | { ok: false; reason: string } {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return { ok: false, reason: 'Not a valid URL (expected https://cloudgz.gravityzone.bitdefender.com or the console origin)' };
  }
  if (u.protocol !== 'https:') return { ok: false, reason: 'Must start with https://' };
  if (u.username || u.password) return { ok: false, reason: 'Must not contain credentials' };
  const p = u.pathname.replace(/\/+$/, '');
  if (p && p !== '/api') return { ok: false, reason: `Use the origin only (${u.origin}), optionally with /api` };
  if (u.search || u.hash) return { ok: false, reason: `Use the origin only (${u.origin})` };
  return { ok: true, value: u.origin };
}

/** The key itself, or the contents of the secret file a secret-path value points at. */
export function resolveApiKeyValue(value: string, env: NodeJS.ProcessEnv = process.env): { key: string; fromPath: boolean } {
  const dir = path.resolve(env.SECRETS_DIR || '/run/secrets');
  if (value.startsWith('/')) {
    const resolved = path.resolve(value);
    if (resolved.startsWith(dir + path.sep)) {
      try {
        return { key: fs.readFileSync(resolved, 'utf8').replace(/\r?\n+$/, '').trim(), fromPath: true };
      } catch {
        return { key: '', fromPath: true };
      }
    }
  }
  return { key: value, fromPath: false };
}

/** The resolved key (for redaction), or null. */
export function apiKeyFromEnv(env: NodeJS.ProcessEnv = process.env): string | null {
  const k = firstSet(env, KEY_VARS);
  if (!k) return null;
  const { key } = resolveApiKeyValue(k.value, env);
  return key || null;
}

export type PublicApiEnvResult =
  | { configured: true; config: PublicApiConfig; source: PublicApiConfigSource; warnings: string[] }
  | { configured: false; reason: 'no_key' | 'no_url' | 'invalid'; message: string; source: PublicApiConfigSource };

/** Public API settings of the running process (BITDEFENDER_API_* or the ENRICHER_* aliases). */
export function readPublicApiConfig(env: NodeJS.ProcessEnv = process.env): PublicApiEnvResult {
  const keyVar = firstSet(env, KEY_VARS);
  const urlVar = firstSet(env, URL_VARS) ?? (env.BITDEFENDER_BASE_URL?.trim() ? { name: 'BITDEFENDER_BASE_URL', value: env.BITDEFENDER_BASE_URL.trim() } : null);
  const resolved = keyVar ? resolveApiKeyValue(keyVar.value, env) : { key: '', fromPath: false };
  const source: PublicApiConfigSource = { url: urlVar?.name ?? null, apiKey: keyVar?.name ?? null, apiKeyFromPath: resolved.fromPath };
  if (!keyVar) return { configured: false, reason: 'no_key', message: 'BITDEFENDER_API_KEY is not set', source };
  if (!resolved.key) return { configured: false, reason: 'invalid', message: `${keyVar.name} names a secret file that is missing or empty`, source };
  if (!urlVar) return { configured: false, reason: 'no_url', message: 'BITDEFENDER_API_URL is not set (nor BITDEFENDER_BASE_URL)', source };
  const url = normalizeApiUrl(urlVar.value);
  if (!url.ok) return { configured: false, reason: 'invalid', message: `${urlVar.name}: ${url.reason}`, source };
  const t = parseInt(env.BITDEFENDER_API_TIMEOUT_MS || '', 10);
  const warnings: string[] = [];
  if (urlVar.name === 'BITDEFENDER_BASE_URL') warnings.push('BITDEFENDER_API_URL is unset: the Public API is called on the console host (BITDEFENDER_BASE_URL).');
  return {
    configured: true,
    config: {
      baseUrl: url.value,
      apiKey: resolved.key,
      tlsInsecure: TLS_INSECURE_VARS.some(n => truthy(env[n])),
      timeoutMs: Number.isFinite(t) && t > 0 ? Math.min(t, 300_000) : DEFAULT_TIMEOUT_MS,
    },
    source,
    warnings,
  };
}

// ---------------------------------------------------------------- errors

export class PublicApiError extends Error {
  constructor(
    message: string,
    /** HTTP status (200 for JSON-RPC level errors, 0 for transport errors). */
    readonly status: number,
    /** JSON-RPC error code (-32601 method missing, -32602 invalid params, …), null otherwise. */
    readonly code: number | null,
    readonly opts: { transient?: boolean; retryAfterMs?: number | null; cause?: unknown } = {},
  ) {
    super(message);
    this.name = 'PublicApiError';
  }

  /** 401: the key is wrong/revoked. 403: the key lacks this API (Network API not enabled). */
  get credentialRejected(): boolean {
    return this.status === 401 || this.status === 403;
  }

  get rateLimited(): boolean {
    return this.status === 429;
  }

  get transient(): boolean {
    return this.opts.transient === true || this.status === 429 || this.status >= 500 || this.status === 0;
  }

  get invalidParams(): boolean {
    return this.code === -32602;
  }
}

/**
 * The key is valid but not allowed this API: HTTP 403, or JSON-RPC -32001 "Authorization error" (documented example
 * details: "API Key is not allowed to access the selected API: Incidents"). -32001 also covers missing user rights and
 * license restrictions; the details text says which.
 */
export function publicApiPermissionMissing(e: unknown): boolean {
  return e instanceof PublicApiError && (e.status === 403 || e.code === -32001);
}

/** The operator-facing meaning of a Public API failure (401/403/429/…). */
export function publicApiHint(e: unknown): string {
  if (e instanceof PublicApiError) {
    if (e.status === 401) return 'HTTP 401: the API key is wrong, revoked or expired. Create a key in Control Center → My Account → API keys and store it in BITDEFENDER_API_KEY.';
    if (e.status === 403) return 'HTTP 403: the key is valid but the API is not enabled for it. Edit the key in Control Center → My Account → API keys and enable the Network API (and General for getApiKeyDetails).';
    if (e.status === 429) return 'HTTP 429: rate limited (~10 requests/s per key). Another service may share the key; raise INVENTORY_PAGE_DELAY_MS.';
    if (e.status === 404 || e.code === -32601) return 'The method/endpoint does not exist on this host: is BITDEFENDER_API_URL the GravityZone console/API origin (not a portal page)?';
    if (e.opts.transient && e.status >= 200 && e.status < 300) return 'The answer is not a JSON-RPC envelope: something in front of the API (SSO page, captive proxy) answered. Check BITDEFENDER_API_URL and the proxy (NO_PROXY).';
    if (e.status >= 500) return `HTTP ${e.status}: the API (or a gateway in front of it) has a server error. Retry later.`;
  }
  const msg = e instanceof Error ? e.message : String(e);
  if (/proxy/i.test(msg)) return `Proxy problem: ${msg}. An internet-facing API host needs HTTPS_PROXY; an internal one belongs in NO_PROXY.`;
  return `Network error: ${msg}. Check BITDEFENDER_API_URL, DNS, firewall, the proxy (HTTPS_PROXY / NO_PROXY) and TLS trust (NODE_EXTRA_CA_CERTS).`;
}

// ---------------------------------------------------------------- transport

export interface ApiHttpRequest {
  url: string;
  headers: Record<string, string>;
  body: string;
  timeoutMs: number;
  tlsInsecure: boolean;
  /** Proxy URL (http://host:port) to tunnel through, or null for a direct connection. */
  proxy: string | null;
  signal?: AbortSignal;
}

export interface ApiHttpResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  bodyText: string;
}

export type ApiTransport = (req: ApiHttpRequest) => Promise<ApiHttpResponse>;

/** HTTP CONNECT tunnel to host:port through an http:// proxy (userinfo → Proxy-Authorization). */
function connectTunnel(proxyUrl: string, host: string, port: number, timeoutMs: number, signal?: AbortSignal): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    let p: URL;
    try {
      p = new URL(proxyUrl);
    } catch {
      reject(new Error('the proxy URL does not parse'));
      return;
    }
    const headers: Record<string, string> = { Host: `${host}:${port}` };
    if (p.username) headers['Proxy-Authorization'] = `Basic ${Buffer.from(`${decodeURIComponent(p.username)}:${decodeURIComponent(p.password)}`).toString('base64')}`;
    const mod = p.protocol === 'https:' ? https : http;
    const req = mod.request({ host: p.hostname, port: p.port || (p.protocol === 'https:' ? 443 : 80), method: 'CONNECT', path: `${host}:${port}`, headers, agent: false });
    const onAbort = () => req.destroy(new Error('aborted'));
    signal?.addEventListener('abort', onAbort, { once: true });
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`proxy CONNECT timed out after ${timeoutMs} ms`)));
    req.once('connect', (res, socket, head) => {
      signal?.removeEventListener('abort', onAbort);
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`proxy CONNECT ${host}:${port} answered HTTP ${res.statusCode}`));
        return;
      }
      // Bytes the proxy sent right after its 200 belong to the tunnel (the TLS handshake).
      if (head && head.length) socket.unshift(head);
      resolve(socket);
    });
    req.once('error', err => {
      signal?.removeEventListener('abort', onAbort);
      reject(new Error(`proxy ${p.host}: ${err.message}`));
    });
    req.end();
  });
}

export const nodeApiTransport: ApiTransport = async req => {
  const u = new URL(req.url);
  const port = u.port ? Number(u.port) : 443;
  const tunnel = req.proxy ? await connectTunnel(req.proxy, u.hostname, port, req.timeoutMs, req.signal) : null;
  return new Promise<ApiHttpResponse>((resolve, reject) => {
    const r = https.request({
      hostname: u.hostname,
      port,
      path: `${u.pathname}${u.search}`,
      method: 'POST',
      headers: { ...req.headers, 'Content-Length': String(Buffer.byteLength(req.body)) },
      rejectUnauthorized: !req.tlsInsecure,
      servername: u.hostname,
      // Own connection, never the global (NODE_USE_ENV_PROXY) agent: the proxy decision is ours.
      agent: false,
      ...(tunnel ? { createConnection: () => tls.connect({ socket: tunnel, servername: u.hostname, rejectUnauthorized: !req.tlsInsecure }) } : {}),
    }, res => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode || 0, headers: res.headers, bodyText: Buffer.concat(chunks).toString('utf8') }));
      res.on('error', reject);
    });
    const onAbort = () => r.destroy(new Error('aborted'));
    req.signal?.addEventListener('abort', onAbort, { once: true });
    r.setTimeout(req.timeoutMs, () => r.destroy(new Error(`timed out after ${req.timeoutMs} ms`)));
    r.on('error', err => { req.signal?.removeEventListener('abort', onAbort); tunnel?.destroy(); reject(err); });
    r.on('close', () => req.signal?.removeEventListener('abort', onAbort));
    r.end(req.body);
  });
};

// ---------------------------------------------------------------- response shapes

/** Standard paged result. */
export interface GzPage<T> {
  total: number;
  page: number;
  perPage: number;
  pagesCount: number;
  items: T[];
}

/** network.getEndpointsList item (docs 77209-128483). */
export interface GzEndpointListItem {
  id: string;
  name?: string;
  label?: string;
  fqdn?: string;
  groupId?: string;
  isManaged?: boolean;
  machineType?: number;
  operatingSystemVersion?: string;
  ip?: string;
  macs?: string[];
  ssid?: string;
  managedWithBest?: boolean;
  policy?: Record<string, unknown>;
}

/**
 * network.getNetworkInventoryItems item. With the recursive computers filter the items are
 * endpoints; console versions either nest the endpoint fields under `details` or flatten them.
 */
export interface GzInventoryItem {
  id: string;
  name?: string;
  type?: number;
  parentId?: string;
  companyId?: string;
  details?: Record<string, unknown>;
  label?: string;
  fqdn?: string;
  ip?: string;
  isManaged?: boolean;
  machineType?: number;
  operatingSystemVersion?: string;
}

/** network.getManagedEndpointDetails (documented response). */
export interface GzEndpointDetails {
  id: string;
  name?: string;
  companyId?: string;
  operatingSystem?: string;
  /** 0 unknown, 1 online, 2 offline, 3 suspended. */
  state?: number;
  ip?: string;
  lastSeen?: string;
  machineType?: number;
  agent?: {
    engineVersion?: string;
    lastUpdate?: string;
    licensed?: number;
    productOutdated?: boolean;
    productVersion?: string;
    signatureOutdated?: boolean;
    type?: number;
  };
  group?: { id?: string; name?: string } & Record<string, unknown>;
  malwareStatus?: { detection?: boolean; infected?: boolean };
  policy?: { id?: string; name?: string; applied?: boolean } & Record<string, unknown>;
  modules?: Record<string, boolean>;
  label?: string;
  /** With options.includeLastLoggedUsers. Strings on the consoles probed so far; objects tolerated. */
  lastLoggedUsers?: Array<string | Record<string, unknown>>;
  managedWithBest?: boolean;
  fqdn?: string;
}

export interface GzApiKeyDetails {
  enabledApis?: string[];
  [k: string]: unknown;
}

interface RpcEnvelope<T> {
  jsonrpc?: string;
  id?: string;
  result?: T;
  error?: { code?: number; message?: string; data?: { details?: string } };
}

// ---------------------------------------------------------------- client

export interface PublicApiClientOptions {
  transport?: ApiTransport;
  env?: NodeJS.ProcessEnv;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  minIntervalMs?: number;
  maxRetries?: number;
  log?: (msg: string) => void;
}

const realSleep = (ms: number): Promise<void> => new Promise(resolve => {
  const t = setTimeout(resolve, ms);
  t.unref?.();
});

function retryAfterMs(h: string | string[] | undefined, now: number): number | null {
  const v = Array.isArray(h) ? h[0] : h;
  if (!v) return null;
  const s = Number(v);
  if (Number.isFinite(s)) return Math.max(0, s * 1000);
  const d = Date.parse(v);
  return Number.isFinite(d) ? Math.max(0, d - now) : null;
}

export class PublicApiClient {
  private readonly transport: ApiTransport;
  private readonly env: NodeJS.ProcessEnv;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly now: () => number;
  private readonly minIntervalMs: number;
  private readonly maxRetries: number;
  private readonly log: (msg: string) => void;
  private nextSlot = 0;
  /** Requests sent (including retries), for lane stats. */
  calls = 0;

  constructor(readonly config: PublicApiConfig, opts: PublicApiClientOptions = {}) {
    this.transport = opts.transport ?? nodeApiTransport;
    this.env = opts.env ?? process.env;
    this.sleep = opts.sleep ?? realSleep;
    this.now = opts.now ?? Date.now;
    this.minIntervalMs = opts.minIntervalMs ?? MIN_INTERVAL_MS;
    this.maxRetries = opts.maxRetries ?? MAX_RETRIES;
    this.log = opts.log ?? ((m: string) => console.warn(m));
  }

  /** The proxy this client uses for the API host (null = direct). */
  proxy(): string | null {
    const d = proxyFor(this.config.baseUrl, this.env);
    if (d.mode !== 'proxy') return null;
    const raw = (['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY'] as const).map(n => this.env[n]).find(v => typeof v === 'string' && v.trim());
    return raw ? raw.trim() : null;
  }

  /** Space requests (≤ 10/s per key, shared by every lane using this client). */
  private async pace(): Promise<void> {
    const now = this.now();
    const wait = this.nextSlot - now;
    this.nextSlot = Math.max(now, this.nextSlot) + this.minIntervalMs;
    if (wait > 0) await this.sleep(wait);
  }

  /** One JSON-RPC call (no retry). */
  async callOnce<T>(area: string, method: string, params: Record<string, unknown> = {}, signal?: AbortSignal): Promise<T> {
    await this.pace();
    this.calls++;
    const url = `${this.config.baseUrl}/api/v1.0/jsonrpc/${area}`;
    let res: ApiHttpResponse;
    try {
      res = await this.transport({
        url,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          Authorization: `Basic ${Buffer.from(`${this.config.apiKey}:`).toString('base64')}`,
        },
        body: JSON.stringify({ jsonrpc: '2.0', method, params, id: crypto.randomUUID() }),
        timeoutMs: this.config.timeoutMs,
        tlsInsecure: this.config.tlsInsecure,
        proxy: this.proxy(),
        signal,
      });
    } catch (e) {
      throw new PublicApiError(`GravityZone ${method}: ${e instanceof Error ? e.message : String(e)}`, 0, null, { transient: true, cause: e });
    }
    if (res.status < 200 || res.status >= 300) {
      throw new PublicApiError(`GravityZone ${method} failed: HTTP ${res.status}`, res.status, null, { retryAfterMs: retryAfterMs(res.headers['retry-after'], this.now()) });
    }
    let env: RpcEnvelope<T>;
    try {
      env = JSON.parse(res.bodyText) as RpcEnvelope<T>;
    } catch {
      throw new PublicApiError(`GravityZone ${method} returned non-JSON (HTTP ${res.status}): not the API (SSO page / proxy page?)`, res.status, null, { transient: true });
    }
    if (!env || typeof env !== 'object' || Array.isArray(env) || (!('result' in env) && !('error' in env))) {
      throw new PublicApiError(`GravityZone ${method}: HTTP ${res.status} reply is JSON but not a JSON-RPC envelope`, res.status, null, { transient: true });
    }
    if (env.error) {
      const details = env.error.data?.details ? `: ${env.error.data.details}` : '';
      throw new PublicApiError(`GravityZone ${method} error ${env.error.code ?? '?'}: ${env.error.message ?? 'unknown'}${details}`, res.status, typeof env.error.code === 'number' ? env.error.code : null);
    }
    return env.result as T;
  }

  /** callOnce with backoff on 429 / 5xx / transport errors (never on 401/403/JSON-RPC errors). */
  async call<T>(area: string, method: string, params: Record<string, unknown> = {}, signal?: AbortSignal): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.callOnce<T>(area, method, params, signal);
      } catch (e) {
        const retryable = e instanceof PublicApiError && (e.status === 429 || e.status >= 500 || e.status === 0) && !signal?.aborted;
        if (!retryable || attempt >= this.maxRetries) throw e;
        const backoff = Math.min(BACKOFF_BASE_MS * 2 ** attempt, BACKOFF_MAX_MS);
        const wait = Math.min(Math.max(e.opts.retryAfterMs ?? 0, backoff), 60_000);
        this.log(`[public-api] ${method}: ${e.message}; retry ${attempt + 1}/${this.maxRetries} in ${wait} ms`);
        await this.sleep(wait);
      }
    }
  }

  /** Cheapest authenticated read; names the APIs the key is enabled for. */
  getApiKeyDetails(signal?: AbortSignal): Promise<GzApiKeyDetails> {
    return this.callOnce<GzApiKeyDetails>('general', 'getApiKeyDetails', {}, signal);
  }

  /** One page of getEndpointsList (without parentId: the default root container only). */
  getEndpointsList(page: number, perPage: number, parentId?: string): Promise<GzPage<GzEndpointListItem>> {
    const params: Record<string, unknown> = { page, perPage: Math.min(Math.max(perPage, 1), 100) };
    if (parentId) params.parentId = parentId;
    return this.call<GzPage<GzEndpointListItem>>('network', 'getEndpointsList', params);
  }

  /**
   * One page of the RECURSIVE flat computers listing (getNetworkInventoryItems with
   * filters.type.computers + filters.depth.allItemsRecursively): every endpoint of the whole
   * tree in one paged list. `perPage: null` omits it (consoles that reject it with -32602).
   */
  getRecursiveComputers(page: number, perPage: number | null): Promise<GzPage<GzInventoryItem>> {
    const params: Record<string, unknown> = {
      page,
      filters: { type: { computers: true }, depth: { allItemsRecursively: true } },
    };
    if (perPage !== null) params.perPage = Math.min(Math.max(perPage, 1), 100);
    return this.call<GzPage<GzInventoryItem>>('network', 'getNetworkInventoryItems', params);
  }

  /**
   * One page of the custom DETECTION rules (Incidents API `getCustomRulesList`, type 1; subtypes default: Basic, YARA,
   * Advanced). The key needs the Incidents API: without it the API answers HTTP 403 or JSON-RPC -32001 ("API Key is
   * not allowed to access the selected API: Incidents"), see publicApiPermissionMissing.
   */
  getCustomRulesList(page: number, perPage: number, signal?: AbortSignal): Promise<GzPage<Record<string, unknown>>> {
    return this.call<GzPage<Record<string, unknown>>>('incidents', 'getCustomRulesList', { type: 1, page, perPage: Math.min(Math.max(perPage, 1), 100) }, signal);
  }

  getManagedEndpointDetails(endpointId: string): Promise<GzEndpointDetails> {
    return this.call<GzEndpointDetails>('network', 'getManagedEndpointDetails', {
      endpointId,
      options: { includeScanLogs: false, includeLastLoggedUsers: true },
    });
  }
}
