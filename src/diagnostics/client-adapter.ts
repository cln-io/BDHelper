/**
 * Feature-detecting wrapper around EDRClient.
 *
 * The diagnostics module must compile against the client both before and after the auth
 * rework (which adds ensureSession()/probeSession()), so it never depends on the concrete
 * class type: every method is looked up at runtime.
 */

export type SessionState = 'none' | 'pending2fa' | 'ok' | 'unknown';

type AnyFn = (...args: unknown[]) => unknown;

const TRACE_MARK = '__diagnoseLoginTrace';

/** One RPC observed while the client logs in (method names and response classes only, no bodies). */
export interface LoginTraceEntry {
  path: string;
  action?: string;
  method?: string;
  csrfInUrl: boolean;
  responseType?: string;
  exceptionType?: string;
  code?: unknown;
  resultKind?: string;
  resultKeys?: string[];
  error?: string;
  ms: number;
}

export class ClientAdapter {
  constructor(private readonly raw: unknown) {}

  private fn(name: string): AnyFn | undefined {
    const c = this.raw as Record<string, unknown> | null;
    if (!c) return undefined;
    const f = c[name];
    return typeof f === 'function' ? (f as AnyFn).bind(c) : undefined;
  }

  has(name: string): boolean {
    return this.fn(name) !== undefined;
  }

  /** Names of the optional/new methods present, so a report shows which client build is running. */
  capabilities(): Record<string, boolean> {
    const names = [
      'ensureSession',
      'probeSession',
      'authenticate',
      'isAuthenticated',
      'getSessionCookies',
      'getSessionInfo',
      'getBaseUrl',
      'generateCurrentTOTP',
      'makeModelRequest',
      'makeAuthenticatedRequest',
      'makeRequest',
    ];
    return Object.fromEntries(names.map((n) => [n, this.has(n)]));
  }

  getBaseUrl(): string {
    const f = this.fn('getBaseUrl');
    const v = f ? f() : undefined;
    const base = typeof v === 'string' && v ? v : process.env.BITDEFENDER_BASE_URL || '';
    return base.replace(/\/$/, '');
  }

  getCookies(): Record<string, string> {
    const f = this.fn('getSessionCookies');
    const v = f ? f() : undefined;
    if (v && typeof v === 'object') {
      const out: Record<string, string> = {};
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) if (typeof val === 'string') out[k] = val;
      return out;
    }
    return {};
  }

  getCsrfToken(): string | null {
    const f = this.fn('getSessionInfo');
    const v = f ? (f() as Record<string, unknown> | undefined) : undefined;
    const t = v?.csrfToken;
    return typeof t === 'string' && t ? t : null;
  }

  isAuthenticated(): boolean {
    const f = this.fn('isAuthenticated');
    try {
      return f ? Boolean(f()) : false;
    } catch {
      return false;
    }
  }

  generateTotp(): string | null {
    const f = this.fn('generateCurrentTOTP');
    if (!f) return null;
    const v = f();
    return typeof v === 'string' ? v : null;
  }

  async probeSession(): Promise<SessionState | string | null> {
    const f = this.fn('probeSession');
    if (!f) return null;
    const v = await f();
    return typeof v === 'string' ? v : 'unknown';
  }

  /**
   * Make sure the client has a session: ensureSession() if the new client provides it,
   * otherwise authenticate() when not yet authenticated (or when `force`).
   */
  async ensureSession(force: boolean = false): Promise<{ via: string; result: unknown }> {
    const ensure = this.fn('ensureSession');
    const auth = this.fn('authenticate');
    if (force && auth) return { via: 'authenticate(force)', result: await auth() };
    if (ensure) return { via: 'ensureSession', result: await ensure() };
    if (this.isAuthenticated()) return { via: 'already_authenticated', result: null };
    if (!auth) throw new Error('client has neither ensureSession() nor authenticate()');
    return { via: 'authenticate', result: await auth() };
  }

  /** Call the client's own RPC helper (for `via:"client"` comparisons). */
  async clientRpc(service: string, kind: 'model' | 'system', action: string, method: string, data: unknown): Promise<unknown> {
    const f = this.fn(kind === 'model' ? 'makeModelRequest' : 'makeAuthenticatedRequest');
    if (!f) throw new Error(`client has no ${kind === 'model' ? 'makeModelRequest' : 'makeAuthenticatedRequest'}()`);
    return f(service, action, method, data);
  }

  /**
   * Run `op` while recording every RPC the client sends through its private `makeRequest`
   * (instance-level override, restored afterwards). Only method names and response classes are
   * recorded, never bodies. If the client has no `makeRequest`, the trace is simply empty.
   */
  async withLoginTrace<T>(op: () => Promise<T>): Promise<{ value?: T; error?: unknown; trace: LoginTraceEntry[]; traced: boolean }> {
    const target = this.raw as Record<string, unknown> | null;
    const trace: LoginTraceEntry[] = [];
    const current = target && typeof target.makeRequest === 'function' ? (target.makeRequest as AnyFn) : undefined;
    // Never stack wrappers (two overlapping diagnose runs): the second run simply runs untraced.
    const original = current && !(current as unknown as Record<string, unknown>)[TRACE_MARK] ? current : undefined;
    const hadOwn = target ? Object.prototype.hasOwnProperty.call(target, 'makeRequest') : false;
    if (target && original) {
      const wrapper = async (...args: unknown[]): Promise<unknown> => {
        const t0 = Date.now();
        const path = typeof args[0] === 'string' ? args[0] : '';
        const body = (args[1] ?? {}) as Record<string, unknown>;
        const entry: LoginTraceEntry = {
          path: path.split('?')[0],
          action: typeof body.action === 'string' ? body.action : undefined,
          method: typeof body.method === 'string' ? body.method : undefined,
          csrfInUrl: Boolean(args[2]) || /csrfToken=/.test(path),
          ms: 0,
        };
        trace.push(entry);
        try {
          const res = await original.apply(target, args);
          entry.ms = Date.now() - t0;
          if (res && typeof res === 'object') {
            const r = res as Record<string, unknown>;
            entry.responseType = typeof r.type === 'string' ? r.type : undefined;
            entry.exceptionType = typeof r.exceptionType === 'string' ? r.exceptionType : undefined;
            entry.code = r.code;
            const result = r.result;
            entry.resultKind = result === null ? 'null' : Array.isArray(result) ? 'array' : typeof result;
            if (result && typeof result === 'object' && !Array.isArray(result)) entry.resultKeys = Object.keys(result).slice(0, 40);
          } else {
            entry.resultKind = `non-object:${typeof res}`;
          }
          return res;
        } catch (e) {
          entry.ms = Date.now() - t0;
          entry.error = e instanceof Error ? e.message : String(e);
          throw e;
        }
      };
      (wrapper as unknown as Record<string, unknown>)[TRACE_MARK] = true;
      target.makeRequest = wrapper;
    }
    try {
      const value = await op();
      return { value, trace, traced: Boolean(original) };
    } catch (error) {
      return { error, trace, traced: Boolean(original) };
    } finally {
      if (target && original) {
        if (hadOwn) target.makeRequest = original;
        else delete target.makeRequest;
      }
    }
  }
}
