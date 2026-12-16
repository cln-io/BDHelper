/**
 * Isolated stage runner: each stage records pass/fail/skip plus the exact request/response;
 * a throwing or hanging stage is recorded as `fail` and the run continues.
 */
import { ClientAdapter } from './client-adapter.js';
import { expectationSummary } from './har-expectations.js';
import { ServiceKind, ServiceName } from './payloads.js';
import { Redactor } from './redact.js';
import { CookieJar, rpcCall, RpcTrace, Transport } from './transport.js';
import { truncateBody, STAGE_BODY_LIMIT } from './truncate.js';

export type StageStatus = 'pass' | 'fail' | 'skip';

export interface StageRequest {
  method: string;
  url: string;
  cookieNames?: string[];
  body?: unknown;
}

export interface StageResponse {
  status: number | null;
  contentType?: string;
  setCookieNames?: string[];
  body?: unknown;
}

export interface SecondaryCall {
  label: string;
  request: StageRequest;
  response: StageResponse | null;
  classification?: unknown;
  ms: number;
  error?: string;
}

export interface StageResult {
  id: string;
  title: string;
  status: StageStatus;
  ms: number;
  request: StageRequest | null;
  response: StageResponse | null;
  observed: Record<string, unknown>;
  expected: string;
  hint: string;
  extra?: SecondaryCall[];
  error?: string;
}

export interface StageOutcome {
  status: StageStatus;
  observed?: Record<string, unknown>;
  hint?: string;
  /** Primary call (request/response are taken from it). */
  trace?: RpcTrace;
  request?: StageRequest | null;
  response?: StageResponse | null;
  extra?: SecondaryCall[];
}

export interface DiagnoseContext {
  client: ClientAdapter;
  transport: Transport;
  redactor: Redactor;
  anonJar: CookieJar;
  query: Record<string, string | undefined>;
  tlsVerify: boolean;
  /** Shared state between stages (rootId, microservicesUrl, incidents...). */
  state: Record<string, unknown>;
  nextTid(): number;
  /** Raw RPC with either the isolated anonymous jar or the client's cookies (+csrfToken). */
  rpc(o: { service: ServiceName; kind: ServiceKind; action: string; method: string; data?: unknown; jar: 'anon' | 'client'; csrf?: boolean; timeoutMs?: number }): Promise<RpcTrace>;
}

export interface StageDef {
  id: string;
  title: string;
  timeoutMs?: number;
  run(ctx: DiagnoseContext): Promise<StageOutcome>;
}

export function createContext(opts: {
  client: ClientAdapter;
  transport: Transport;
  redactor: Redactor;
  query?: Record<string, string | undefined>;
  tlsVerify?: boolean;
}): DiagnoseContext {
  let tid = 1;
  const anonJar = new CookieJar({ lang: 'en_US' });
  const ctx: DiagnoseContext = {
    client: opts.client,
    transport: opts.transport,
    redactor: opts.redactor,
    anonJar,
    query: opts.query ?? {},
    tlsVerify: opts.tlsVerify ?? true,
    state: {},
    nextTid: () => tid++,
    async rpc(o) {
      const baseUrl = opts.client.getBaseUrl();
      let cookieHeader: string;
      let csrf: string | null = null;
      if (o.jar === 'anon') {
        cookieHeader = anonJar.header();
      } else {
        const cookies = opts.client.getCookies();
        opts.redactor.addCookies(cookies);
        cookieHeader = Object.entries(cookies)
          .map(([k, v]) => `${k}=${v}`)
          .join('; ');
        csrf = o.csrf === false ? null : opts.client.getCsrfToken();
        opts.redactor.addSecret(csrf);
      }
      const trace = await rpcCall(opts.transport, {
        baseUrl,
        service: o.service,
        kind: o.kind,
        action: o.action,
        method: o.method,
        data: o.data,
        tid: ctx.nextTid(),
        cookieHeader,
        csrfToken: csrf,
        timeoutMs: o.timeoutMs,
        tlsVerify: ctx.tlsVerify,
      });
      if (o.jar === 'anon') {
        anonJar.absorb(trace.setCookieRaw);
        opts.redactor.addCookies(anonJar.toRecord());
      }
      return trace;
    },
  };
  return ctx;
}

/** Convert a trace into the (still unredacted) request/response pair of a stage report. */
export function traceToReport(trace: RpcTrace, limit: number = STAGE_BODY_LIMIT): { request: StageRequest; response: StageResponse | null } {
  return {
    request: { ...trace.request },
    response: trace.response ? { ...trace.response, body: truncateBody(trace.response.body, limit) } : null,
  };
}

export function secondary(label: string, trace: RpcTrace, limit: number = 1024): SecondaryCall {
  const r = traceToReport(trace, limit);
  return { label, request: r.request, response: r.response, classification: trace.classification, ms: trace.ms, ...(trace.error ? { error: trace.error } : {}) };
}

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    p.finally(() => timer && clearTimeout(timer)),
    new Promise<T>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`stage ${label} timed out after ${ms} ms`)), ms);
    }),
  ]);
}

export async function runStage(def: StageDef, ctx: DiagnoseContext): Promise<StageResult> {
  const t0 = Date.now();
  const base: StageResult = {
    id: def.id,
    title: def.title,
    status: 'fail',
    ms: 0,
    request: null,
    response: null,
    observed: {},
    expected: expectationSummary(def.id),
    hint: '',
  };
  try {
    const out = await withTimeout(def.run(ctx), def.timeoutMs ?? 45000, def.id);
    const fromTrace = out.trace ? traceToReport(out.trace) : undefined;
    const observed = { ...(out.observed ?? {}) };
    if (out.trace) {
      observed.rpc = out.trace.classification;
      if (out.trace.error) observed.transportError = out.trace.error;
    }
    return {
      ...base,
      status: out.status,
      ms: Date.now() - t0,
      request: out.request !== undefined ? out.request : fromTrace?.request ?? null,
      response: out.response !== undefined ? out.response : fromTrace?.response ?? null,
      observed,
      hint: out.hint ?? '',
      ...(out.extra && out.extra.length ? { extra: out.extra } : {}),
    };
  } catch (e) {
    const err = e instanceof Error ? e : new Error(String(e));
    return {
      ...base,
      status: 'fail',
      ms: Date.now() - t0,
      error: `${err.name}: ${err.message}`,
      observed: { stack: (err.stack || '').split('\n').slice(1, 5).map((l) => l.trim()) },
      hint: 'The stage threw before producing a result; see error/stack. Other stages still ran.',
    };
  }
}

export interface DiagnoseSummary {
  pass: number;
  fail: number;
  skip: number;
  failed: string[];
}

export async function runStages(defs: StageDef[], ctx: DiagnoseContext): Promise<{ summary: DiagnoseSummary; stages: StageResult[] }> {
  const stages: StageResult[] = [];
  for (const def of defs) stages.push(await runStage(def, ctx));
  const summary: DiagnoseSummary = { pass: 0, fail: 0, skip: 0, failed: [] };
  for (const s of stages) {
    summary[s.status]++;
    if (s.status === 'fail') summary.failed.push(s.id);
  }
  // Redact last, over the whole structure (secrets registered during the run included).
  return ctx.redactor.redact({ summary, stages });
}
