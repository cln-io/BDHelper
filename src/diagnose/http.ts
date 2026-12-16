/**
 * JSON-or-SSE delivery of a connectivity run, shared by /setup/api/connectivity and
 * /api/diagnose/connectivity.
 *
 *   `Accept: text/event-stream` or `?stream=1` → Server-Sent Events, in order:
 *     event: plan    {steps:[{key,label}], state, target, source}
 *     event: step    DiagStep (one per finished step)
 *     event: state   DiagStateReport | {unavailable}
 *     event: report  DiagReport (carries plan and state too)
 *     event: error   {error}  (the run itself broke)
 *   otherwise one JSON DiagReport. A client that hangs up aborts the run.
 */
import type { Request, Response } from 'express';
import type { RunConnectivityOptions } from './runner.js';
import type { DiagReport } from './types.js';

export const SSE_KEEPALIVE_MS = 10_000;

export function wantsStream(req: Request): boolean {
  const s = typeof req.query.stream === 'string' ? req.query.stream : '';
  if (s === '1' || s === 'true') return true;
  return /\btext\/event-stream\b/i.test(String(req.headers.accept ?? ''));
}

export type RunHooks = Pick<RunConnectivityOptions, 'signal' | 'onPlan' | 'onStep' | 'onState'>;

export interface RespondOptions {
  /** JSON writer (setup uses sendJsonQuiet). */
  json: (res: Response, status: number, body: unknown) => void;
  /** Shape the JSON / final report (e.g. add the legacy view). */
  transform?: (report: DiagReport) => unknown;
  /** Called with the finished report (audit/log line). */
  onDone?: (report: DiagReport) => void;
}

export async function respondConnectivity(req: Request, res: Response, run: (hooks: RunHooks) => Promise<DiagReport>, o: RespondOptions): Promise<void> {
  const ctl = new AbortController();
  res.on('close', () => { if (!res.writableFinished) ctl.abort(new Error('client closed the connectivity request')); });

  if (!wantsStream(req)) {
    try {
      const report = await run({ signal: ctl.signal });
      if (ctl.signal.aborted) return;
      o.onDone?.(report);
      o.json(res, 200, o.transform ? o.transform(report) : report);
    } catch (e) {
      console.error(`[diagnose] connectivity run failed: ${e instanceof Error ? e.name : 'error'}`);
      if (!res.headersSent) o.json(res, 500, { error: `connectivity run failed: ${e instanceof Error ? e.name : 'error'}` });
    }
    return;
  }

  res.status(200);
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();
  const send = (event: string, data: unknown): void => {
    if (ctl.signal.aborted || res.writableEnded) return;
    res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  };
  const keepalive = setInterval(() => { if (!res.writableEnded) res.write(': keepalive\n\n'); }, SSE_KEEPALIVE_MS);
  keepalive.unref?.();
  try {
    const report = await run({
      signal: ctl.signal,
      onPlan: outline => send('plan', outline),
      onStep: step => send('step', step),
      onState: state => send('state', state),
    });
    if (!ctl.signal.aborted) o.onDone?.(report);
    send('report', o.transform ? o.transform(report) : report);
  } catch (e) {
    console.error(`[diagnose] connectivity stream failed: ${e instanceof Error ? e.name : 'error'}`);
    // Fixed text: a raw exception message could carry a credential.
    send('error', { error: `connectivity run failed (${e instanceof Error ? e.name : 'error'}); see the server log` });
  } finally {
    clearInterval(keepalive);
    if (!res.writableEnded && !res.destroyed) res.end();
  }
}
