/**
 * HTTP handler of the firewall check (runNetworkCheck in ./network.ts), mounted at
 * GET /dashboard/api/network (admins, Status page). Rate limited per IP, aborted when the
 * client goes away, the report redacted with every secret this process knows.
 */
import os from 'os';
import type { Request, RequestHandler, Response } from 'express';
import { Redactor } from '../diagnostics/redact.js';
import { RateLimiter } from '../diagnostics/security.js';
import { processSecrets } from './log-ring.js';
import { runNetworkCheck } from './network.js';
import { defaultDiagDeps, type DiagDeps } from './runner.js';

export interface NetworkCheckOptions {
  env?: NodeJS.ProcessEnv;
  /** Network primitive overrides (tests: lookup / tcpConnect / tlsProbe / transport). */
  deps?: Partial<DiagDeps>;
  /** Redactor with the live session secrets (DiagnoseService.redactor); default: process secrets. */
  redactor?: () => Redactor;
  /** Runs per IP (default 12 / 60 s). */
  rateLimit?: { max: number; windowMs: number };
  totalCapMs?: number;
  tcpTimeoutMs?: number;
  discoveryMs?: number;
  /** Shown as the source node in the report and the ticket (default os.hostname()). */
  hostname?: string;
  /** Log line prefix (default `[network]`). */
  logPrefix?: string;
}

function send(res: Response, status: number, body: unknown): void {
  res.status(status).json(body);
}

/** [rate limit, handler] for `router.get(path, ...networkCheckHandlers(o))`. */
export function networkCheckHandlers(o: NetworkCheckOptions = {}): RequestHandler[] {
  const env = o.env ?? process.env;
  const limiter = new RateLimiter(o.rateLimit?.max ?? 12, o.rateLimit?.windowMs ?? 60_000);
  const redactor = o.redactor ?? ((): Redactor => new Redactor(processSecrets(env)));
  const prefix = o.logPrefix ?? '[network]';
  const limit: RequestHandler = (req, res, next) => {
    const wait = limiter.check(req.ip || req.socket?.remoteAddress || 'unknown');
    if (wait > 0) {
      const s = Math.ceil(wait / 1000);
      res.setHeader('Retry-After', String(s));
      send(res, 429, { error: 'Rate limit exceeded for firewall checks', retryAfterSeconds: s });
      return;
    }
    next();
  };
  const handler: RequestHandler = (_req: Request, res: Response, next) => {
    const ctl = new AbortController();
    res.on('close', () => { if (!res.writableFinished) ctl.abort(new Error('client closed')); });
    const deps: DiagDeps = { ...defaultDiagDeps, ...(o.deps ?? {}), env };
    runNetworkCheck(deps, {
      hostname: o.hostname ?? os.hostname(), signal: ctl.signal,
      totalCapMs: o.totalCapMs, tcpTimeoutMs: o.tcpTimeoutMs, discoveryMs: o.discoveryMs,
    }).then(report => {
      if (ctl.signal.aborted) return;
      console.log(`${prefix} firewall check: ${report.targets.map(t => `${t.key}:${t.status}`).join(' ')} · ${report.durationMs} ms`);
      send(res, 200, redactor().redact(report));
    }).catch(next);
  };
  return [limit, handler];
}
