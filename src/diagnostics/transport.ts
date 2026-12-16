/**
 * Minimal, side-effect-free HTTPS transport for diagnostics.
 *
 * It deliberately does NOT go through EDRClient.makeRequest: that method mutates the client
 * session (e.g. wipes cookies on `result:null`) and hides the HTTP status. Here we send exactly
 * the browser's request shape (headers from the HARs) using either the client's cookies/csrfToken
 * or an isolated anonymous cookie jar, and return status + raw body.
 */
import http from 'http';
import https from 'https';
import zlib from 'zlib';
import { rpcEnvelope, rpcPath, ServiceKind, ServiceName } from './payloads.js';

export interface RawRequest {
  method: 'GET' | 'POST';
  url: string;
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
  tlsVerify: boolean;
  /**
   * Own connection (agent: false) instead of the global agent: never pooled, and never routed
   * through NODE_USE_ENV_PROXY. This is how EDRClient connects (its own https.Agent).
   */
  direct?: boolean;
}

export interface RawResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  bodyText: string;
}

export type Transport = (req: RawRequest) => Promise<RawResponse>;

export const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0';

export const httpsTransport: Transport = (req) =>
  new Promise<RawResponse>((resolve, reject) => {
    const u = new URL(req.url);
    const mod = u.protocol === 'http:' ? http : https;
    const headers: Record<string, string> = { ...req.headers };
    if (req.body !== undefined) headers['Content-Length'] = String(Buffer.byteLength(req.body));
    const r = mod.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (u.protocol === 'http:' ? 80 : 443),
        path: `${u.pathname}${u.search}`,
        method: req.method,
        headers,
        ...(u.protocol === 'https:' ? { rejectUnauthorized: req.tlsVerify } : {}),
        ...(req.direct ? { agent: false } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          let buf = Buffer.concat(chunks);
          const enc = String(res.headers['content-encoding'] || '').toLowerCase();
          try {
            if (enc === 'gzip') buf = zlib.gunzipSync(buf);
            else if (enc === 'deflate') buf = zlib.inflateSync(buf);
            else if (enc === 'br') buf = zlib.brotliDecompressSync(buf);
          } catch {
            /* leave as-is; body will look garbled, which is itself diagnostic */
          }
          resolve({ status: res.statusCode || 0, headers: res.headers, bodyText: buf.toString('utf8') });
        });
        res.on('error', reject);
      }
    );
    r.setTimeout(req.timeoutMs, () => r.destroy(new Error(`timeout after ${req.timeoutMs} ms`)));
    r.on('error', reject);
    if (req.body !== undefined) r.write(req.body);
    r.end();
  });

/** Tiny cookie jar for the anonymous (pre-login) probe; never shared with the EDR client. */
export class CookieJar {
  private cookies = new Map<string, string>();
  constructor(initial: Record<string, string> = {}) {
    for (const [k, v] of Object.entries(initial)) this.cookies.set(k, v);
  }
  header(): string {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }
  names(): string[] {
    return [...this.cookies.keys()];
  }
  values(): string[] {
    return [...this.cookies.values()];
  }
  toRecord(): Record<string, string> {
    return Object.fromEntries(this.cookies.entries());
  }
  /** Apply Set-Cookie headers; returns the cookie names that were set. */
  absorb(setCookie: string | string[] | undefined): string[] {
    const list = setCookie === undefined ? [] : Array.isArray(setCookie) ? setCookie : [setCookie];
    const names: string[] = [];
    for (const line of list) {
      const first = line.split(';')[0];
      const eq = first.indexOf('=');
      if (eq <= 0) continue;
      const name = first.slice(0, eq).trim();
      const value = first.slice(eq + 1).trim();
      names.push(name);
      if (value === '' || value === 'deleted') this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    return names;
  }
}

export function setCookieNames(setCookie: string | string[] | undefined): string[] {
  const list = setCookie === undefined ? [] : Array.isArray(setCookie) ? setCookie : [setCookie];
  return list.map((l) => l.split(';')[0].split('=')[0].trim()).filter(Boolean);
}

/** Classification of the GravityZone JSON-RPC envelope. */
export interface RpcClassification {
  kind: 'result' | 'exception' | 'non_json' | 'http_error' | 'transport_error' | 'unexpected';
  resultKind?: string;
  resultKeys?: string[];
  exceptionType?: string;
  code?: unknown;
  message?: string;
}

export function classifyRpc(status: number, body: unknown): RpcClassification {
  if (status >= 400) {
    return { kind: 'http_error', message: typeof body === 'string' ? body.slice(0, 200) : undefined };
  }
  if (typeof body === 'string') return { kind: 'non_json', message: body.slice(0, 200) };
  if (!body || typeof body !== 'object') return { kind: 'unexpected' };
  const b = body as Record<string, unknown>;
  if (b.type === 'exception') {
    return {
      kind: 'exception',
      exceptionType: typeof b.exceptionType === 'string' ? b.exceptionType : undefined,
      code: b.code,
      message: typeof b.message === 'string' ? b.message : undefined,
    };
  }
  if (b.type === 'rpc' && 'result' in b) {
    const r = b.result;
    return {
      kind: 'result',
      resultKind: r === null ? 'null' : Array.isArray(r) ? 'array' : typeof r,
      resultKeys: r && typeof r === 'object' && !Array.isArray(r) ? Object.keys(r).slice(0, 60) : undefined,
    };
  }
  return { kind: 'unexpected', resultKeys: Object.keys(b).slice(0, 20) };
}

export interface RpcCallOptions {
  baseUrl: string;
  service: ServiceName;
  kind: ServiceKind;
  action: string;
  method: string;
  data?: unknown;
  tid: number;
  cookieHeader: string;
  csrfToken?: string | null;
  timeoutMs?: number;
  tlsVerify: boolean;
  direct?: boolean;
}

/** Everything about one RPC round trip, ready to embed in a stage report (redact before returning!). */
export interface RpcTrace {
  request: { method: 'POST'; url: string; cookieNames: string[]; body: unknown };
  response: { status: number; contentType?: string; setCookieNames: string[]; body: unknown } | null;
  classification: RpcClassification;
  ms: number;
  error?: string;
  /** Unredacted parsed body for in-process inspection; strip before serialising. */
  parsed?: unknown;
  setCookieRaw?: string | string[];
}

export async function rpcCall(transport: Transport, o: RpcCallOptions): Promise<RpcTrace> {
  const path = rpcPath(o.service, o.kind);
  const url = `${o.baseUrl}${path}${o.csrfToken ? `?csrfToken=${o.csrfToken}` : ''}`;
  const envelope = rpcEnvelope(o.action, o.method, o.data ?? {}, o.tid);
  const body = JSON.stringify(envelope);
  const cookieNames = o.cookieHeader
    ? o.cookieHeader.split(';').map((p) => p.split('=')[0].trim()).filter(Boolean)
    : [];
  const headers: Record<string, string> = {
    Accept: '*/*',
    'Accept-Encoding': 'gzip, deflate',
    'Content-Type': 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
    Origin: o.baseUrl,
    Referer: `${o.baseUrl}/`,
    'User-Agent': BROWSER_UA,
  };
  if (o.cookieHeader) headers.Cookie = o.cookieHeader;
  const t0 = Date.now();
  const request = { method: 'POST' as const, url, cookieNames, body: envelope };
  try {
    const res = await transport({ method: 'POST', url, headers, body, timeoutMs: o.timeoutMs ?? 20000, tlsVerify: o.tlsVerify, ...(o.direct ? { direct: true } : {}) });
    let parsed: unknown = res.bodyText;
    try {
      parsed = JSON.parse(res.bodyText);
    } catch {
      /* keep text */
    }
    const ct = res.headers['content-type'];
    return {
      request,
      response: {
        status: res.status,
        contentType: Array.isArray(ct) ? ct[0] : ct,
        setCookieNames: setCookieNames(res.headers['set-cookie']),
        body: parsed,
      },
      classification: classifyRpc(res.status, parsed),
      ms: Date.now() - t0,
      parsed,
      setCookieRaw: res.headers['set-cookie'],
    };
  } catch (e) {
    return {
      request,
      response: null,
      classification: { kind: 'transport_error', message: e instanceof Error ? e.message : String(e) },
      ms: Date.now() - t0,
      error: e instanceof Error ? `${e.name}: ${e.message}${(e as NodeJS.ErrnoException).code ? ` (${(e as NodeJS.ErrnoException).code})` : ''}` : String(e),
    };
  }
}
