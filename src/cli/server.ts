/**
 * The running server, as the CLI reaches it: `http://127.0.0.1:$PORT` (PORT default 3000), or `--url <base>`.
 *
 * The CLI never logs into the GravityZone console itself. The server owns the one console session (2FA login,
 * session cookies, websocket); a second login from this process would spend a TOTP code the server may need, could
 * trip the rejected-login guard, and would not share the server's session anyway. Everything live goes through the
 * server's existing endpoints over this client: /api/health, /api/auth/status, /dashboard/api/*, /api/diagnose/* (with
 * X-Diagnose-Token from DIAGNOSE_TOKEN) and /mcp (with the caller's bearer token).
 *
 * Loopback calls carry no X-Authentik-* headers: the dashboard treats them as direct access (admin) unless
 * DASHBOARD_REQUIRE_AUTH=true, which answers 401 and is reported as such. No auth layer is added here.
 */
import http from 'node:http';
import https from 'node:https';
import { CliError, UnreachableError, UsageError, flag, type Args } from './common.js';

export interface ServerResponse { status: number; headers: http.IncomingHttpHeaders; text: string; body: unknown }

export interface ServerTarget {
  base: URL;
  /** True for 127.0.0.1 / ::1 / localhost. */
  loopback: boolean;
  /** --url was given. */
  explicit: boolean;
}

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

export function serverTarget(a: Args, env: NodeJS.ProcessEnv): ServerTarget {
  const raw = flag(a, 'url');
  const port = Number((env.PORT || '').trim() || 3000);
  let base: URL;
  try {
    base = new URL(raw ?? `http://127.0.0.1:${Number.isInteger(port) && port > 0 ? port : 3000}`);
  } catch {
    throw new UsageError('--url must be an absolute http(s) URL such as http://127.0.0.1:3000');
  }
  if (base.protocol !== 'http:' && base.protocol !== 'https:') throw new UsageError('--url must be http or https');
  if (base.username || base.password) throw new UsageError('--url must not carry credentials');
  base.pathname = base.pathname.replace(/\/+$/, '');
  base.search = '';
  base.hash = '';
  return { base, loopback: LOOPBACK.has(base.hostname), explicit: raw !== undefined };
}

/** Where a credential (diagnose token, MCP token) may be sent: this machine, or a server reached over TLS. */
export function mayCarryCredentials(t: ServerTarget): boolean {
  return t.loopback || t.base.protocol === 'https:';
}

/** The base path of --url without a trailing slash ('' for the root). */
const prefixOf = (t: ServerTarget): string => t.base.pathname.replace(/\/+$/, '');

export function describeTarget(t: ServerTarget): string {
  return `${t.base.origin}${prefixOf(t)}`;
}

export interface RequestOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: unknown;
  timeoutMs?: number;
}

/** One HTTP request to the server; JSON bodies parsed. Connection failures are UnreachableError (exit 3). */
export function request(t: ServerTarget, pathAndQuery: string, opts: RequestOptions = {}): Promise<ServerResponse> {
  const url = new URL(`${t.base.origin}${prefixOf(t)}${pathAndQuery}`);
  const payload = opts.body === undefined ? null : Buffer.from(JSON.stringify(opts.body), 'utf8');
  const headers: Record<string, string> = { Accept: 'application/json', 'User-Agent': 'bdhelper-cli', ...(opts.headers ?? {}) };
  if (payload) { headers['Content-Type'] = 'application/json'; headers['Content-Length'] = String(payload.length); }
  const lib = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = lib.request(url, { method: opts.method ?? 'GET', headers, timeout: opts.timeoutMs ?? 15_000 }, res => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let body: unknown = null;
        if ((res.headers['content-type'] ?? '').includes('json')) { try { body = JSON.parse(text); } catch { body = null; } }
        resolve({ status: res.statusCode ?? 0, headers: res.headers, text, body });
      });
      res.on('error', e => reject(new UnreachableError(`the server at ${describeTarget(t)} broke off the answer (${(e as { code?: string }).code ?? e.message})`)));
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
    req.on('error', e => {
      const code = (e as { code?: string }).code ?? e.message;
      reject(new UnreachableError(`the server at ${describeTarget(t)} is not reachable (${code}): is it running${t.explicit ? '' : ` on port ${t.base.port || '80'} (PORT)`}?`));
    });
    if (payload) req.write(payload);
    req.end();
  });
}

/** GET a JSON endpoint; HTTP errors become CliError with the server's own error text. */
export async function getJson(t: ServerTarget, p: string, headers: Record<string, string> = {}, timeoutMs?: number): Promise<unknown> {
  const r = await request(t, p, { headers, ...(timeoutMs ? { timeoutMs } : {}) });
  if (r.status >= 400) throw httpError(r, p);
  return r.body;
}

/** The error of a non-2xx answer, in the server's words when it gave some. */
export function httpError(r: ServerResponse, p: string): CliError {
  const b = (r.body && typeof r.body === 'object' ? r.body : {}) as Record<string, unknown>;
  const said = [b.error, b.message, b.hint].filter(x => typeof x === 'string' && x).join(': ');
  if (r.status === 401 && /authentik/i.test(r.text)) return new CliError(`${p} answered 401: DASHBOARD_REQUIRE_AUTH=true refuses direct (loopback) access; use the dashboard through Traefik, or read the local files`);
  return new CliError(`${p} answered HTTP ${r.status}${said ? `: ${said}` : ''}`);
}

/** The X-Diagnose-Token header, or a usage error naming what is missing. Never printed. */
export function diagnoseHeaders(t: ServerTarget, env: NodeJS.ProcessEnv): Record<string, string> {
  const token = (env.DIAGNOSE_TOKEN ?? '').trim();
  if (!token) throw new UsageError('DIAGNOSE_TOKEN is not set in this environment (nor as /run/secrets/DIAGNOSE_TOKEN): the /api/diagnose routes need it');
  if (!mayCarryCredentials(t)) throw new UsageError('the diagnose token is only sent to this machine or over https: use --url https://… or run inside the container');
  return { 'X-Diagnose-Token': token };
}
