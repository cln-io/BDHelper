/**
 * The ONE console connectivity runner (src/diagnose). `runConnectivity(plan, opts)` walks
 *
 *   config → dns → tcp → tls → http → auth → probe → ws
 *
 * SEQUENTIALLY against the console of a plan (./plan.ts: the running configuration or the
 * /setup form values), reporting each finished step through `onStep` (the SSE routes stream
 * them) and returning one `DiagReport`; then, when given, the local STATE report (./state.ts).
 *
 *   - Every step is bounded by its own budget (≤ DIAG_STEP_MAX_TIMEOUT_MS) through ONE
 *     AbortSignal per step, linked to the caller's run signal (a client that hangs up aborts
 *     the run), and the whole run is capped (default 90 s).
 *   - A fail on dns / tcp / tls, a transport failure of http, or a failed login marks the later
 *     steps `skipped` with `skippedBecause`.
 *   - Same transport as the console client: EDRClient uses its own https.Agent, so it connects
 *     DIRECTLY whatever HTTP(S)_PROXY says; the chain does too (and reports, as a warn, when the
 *     environment would send the console host through a proxy: it must be in NO_PROXY).
 *   - TLS is judged with the client's trust: Node's roots + NODE_EXTRA_CA_CERTS; with
 *     BITDEFENDER_TLS_INSECURE an untrusted chain is a warn, not a fail.
 *   - The login uses a THROWAWAY client (own cookie jar and session, never the server's shared
 *     EDRClient), disposed at the end. Every step goes through the diagnostics Redactor with the
 *     password, seed, TOTP codes, cookies and csrfToken registered as secrets.
 *
 * Every network primitive is an injectable `DiagDeps` member (tests drive the chain with fakes).
 */
import crypto from 'crypto';
import dns from 'dns/promises';
import fs from 'fs';
import net from 'net';
import tls from 'tls';
import { EDRClient, type LoginTrace } from '../client/edr-client.js';
import { buildNirvanaPayload, resolveWsUrls } from '../diagnostics/payloads.js';
import { Redactor } from '../diagnostics/redact.js';
import { BROWSER_UA, CookieJar, httpsTransport, rpcCall, type RawResponse, type RpcTrace, type Transport } from '../diagnostics/transport.js';
import { runWsProbe, type IoFactory } from '../diagnostics/ws-probe.js';
import type { BitdefenderConfig } from '../types/index.js';
import type { ApiTransport } from '../inventory/public-api-client.js';
import { API_KEY_STEP_BUDGET_MS, runApiKeyStep } from './api-key.js';
import { errMsg, LOGIN_REASON_TEXT, loginFailure, networkHint, rpcFailHint, CA_FIX } from './hints.js';
import type { ConsoleInput, ConsolePlan } from './plan.js';
import { proxyFor, type ProxyDecision } from './proxy.js';
import type {
  DiagEvidence, DiagPlanOutline, DiagReport, DiagStateReport, DiagStateResult, DiagStep, DiagStepKey, DiagStepStatus, DiagTarget, DiagVerdict,
} from './types.js';

/** Ceiling on ONE step (the login is several RPCs, hence 30 s). */
export const DIAG_STEP_MAX_TIMEOUT_MS = 30_000;
export const DIAG_TOTAL_CAP_MS = 90_000;
/** A certificate expiring sooner than this is a warn. */
export const DIAG_CERT_WARN_DAYS = 14;
/** Clock difference to the console above which TOTP codes may be rejected. */
export const DIAG_CLOCK_SKEW_WARN_S = 20;

export const DIAG_STEP_LABELS: Record<DiagStepKey, string> = {
  config: 'Config',
  dns: 'DNS',
  tcp: 'TCP',
  tls: 'TLS',
  http: 'HTTP',
  sso: 'SSO login host',
  auth: 'Login',
  probe: 'Device read',
  ws: 'WebSocket',
  api_key: 'Public API key',
};

export const DIAG_CHAIN: readonly DiagStepKey[] = ['config', 'dns', 'tcp', 'tls', 'http', 'sso', 'auth', 'probe', 'ws'];

export const DIAG_STEP_BUDGET_MS: Record<DiagStepKey, number> = {
  config: 1000, dns: 5000, tcp: 8000, tls: 10_000, http: 12_000, sso: 15_000, auth: 30_000, probe: 20_000, ws: 12_000, api_key: 25_000,
};

// ---------------------------------------------------------------- injectable primitives

type RpcLike = { result?: unknown } & Record<string, unknown>;

/** The part of EDRClient the auth/probe/ws steps use (tests pass a mock). */
export interface ConsoleClient {
  authenticate(): Promise<unknown>;
  /** Label of the next login in the console login log (optional: test doubles omit it). */
  labelNextLogin?(label: string): void;
  generateCurrentTOTP(): string;
  makeAuthenticatedRequest(service: string, action: string, method: string, data?: unknown): Promise<RpcLike>;
  makeModelRequest(service: string, action: string, method: string, data?: unknown): Promise<RpcLike>;
  getSessionCookies(): Record<string, string>;
  getCookieAttributes?(): Record<string, { domain: string | null; path: string | null }>;
  getSessionInfo?(): { csrfToken: string | null };
  /** Shapes / fingerprints of the last login's RPCs (EDRClient.getLoginTrace). */
  getLoginTrace?(): LoginTrace | null;
  dispose?(): void;
}

export type ConsoleClientFactory = (config: BitdefenderConfig) => ConsoleClient;

export const defaultClientFactory: ConsoleClientFactory = config => new EDRClient(config) as unknown as ConsoleClient;

export interface DiagTlsPeer {
  /** Chain verified against Node's roots + NODE_EXTRA_CA_CERTS. */
  authorized: boolean;
  authorizationError: string | null;
  hostnameError: string | null;
  protocol: string | null;
  subjectCN: string | null;
  issuer: string | null;
  validTo: string | null;
  altNames: number;
}

export interface DiagDeps {
  lookup(host: string): Promise<Array<{ address: string; family: number }>>;
  tcpConnect(o: { host: string; port: number; signal: AbortSignal }): Promise<void>;
  tlsProbe(o: { host: string; port: number; servername: string | null; signal: AbortSignal }): Promise<DiagTlsPeer>;
  /** http GET + the anonymous pre-login RPCs (always sent `direct`). */
  transport: Transport;
  clientFactory: ConsoleClientFactory;
  ioFactory?: IoFactory;
  /** Public API HTTP transport of the api_key step (default: nodeApiTransport). */
  apiTransport?: ApiTransport;
  env: NodeJS.ProcessEnv;
  now(): number;
}

function abortError(signal: AbortSignal): Error {
  const r: unknown = signal.reason;
  return r instanceof Error ? r : new Error('aborted');
}

/** Resolve `p`, or reject the moment `signal` aborts. */
export function raceAbort<T>(p: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(abortError(signal));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(abortError(signal));
    signal.addEventListener('abort', onAbort, { once: true });
    p.then(
      v => { signal.removeEventListener('abort', onAbort); resolve(v); },
      (e: unknown) => { signal.removeEventListener('abort', onAbort); reject(e instanceof Error ? e : new Error(String(e))); },
    );
  });
}

function defaultTcpConnect(o: { host: string; port: number; signal: AbortSignal }): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (o.signal.aborted) { reject(abortError(o.signal)); return; }
    const socket = net.connect({ host: o.host, port: o.port });
    const onAbort = () => { socket.destroy(); reject(abortError(o.signal)); };
    o.signal.addEventListener('abort', onAbort, { once: true });
    socket.once('connect', () => { o.signal.removeEventListener('abort', onAbort); socket.destroy(); resolve(); });
    socket.once('error', err => { o.signal.removeEventListener('abort', onAbort); socket.destroy(); reject(err); });
  });
}

function certName(o: unknown): string | null {
  if (!o || typeof o !== 'object') return null;
  const r = o as Record<string, unknown>;
  const p = (v: unknown) => (Array.isArray(v) ? v.join(', ') : typeof v === 'string' ? v : null);
  return p(r.CN) ?? p(r.O) ?? null;
}

function defaultTlsProbe(o: { host: string; port: number; servername: string | null; signal: AbortSignal }): Promise<DiagTlsPeer> {
  return new Promise<DiagTlsPeer>((resolve, reject) => {
    if (o.signal.aborted) { reject(abortError(o.signal)); return; }
    // rejectUnauthorized:false so the handshake COMPLETES and the step can say WHICH trust
    // problem the chain has; the verdict comes from `authorized`, never from "it connected".
    // No `ca`: Node's default roots + NODE_EXTRA_CA_CERTS, exactly what EDRClient's agent trusts.
    const sock = tls.connect({ host: o.host, port: o.port, servername: o.servername ?? undefined, rejectUnauthorized: false });
    const done = (err: Error | null, peer?: DiagTlsPeer) => {
      o.signal.removeEventListener('abort', onAbort);
      sock.destroy();
      if (err) reject(err); else resolve(peer as DiagTlsPeer);
    };
    const onAbort = () => done(abortError(o.signal));
    o.signal.addEventListener('abort', onAbort, { once: true });
    sock.once('secureConnect', () => {
      const cert = sock.getPeerCertificate();
      const has = cert && Object.keys(cert).length > 0;
      const idErr = o.servername && has ? tls.checkServerIdentity(o.servername, cert) : undefined;
      const authErr = sock.authorizationError as unknown;
      done(null, {
        authorized: sock.authorized,
        authorizationError: authErr ? String((authErr as { code?: string }).code ?? authErr) : null,
        hostnameError: idErr ? idErr.message : null,
        protocol: sock.getProtocol() ?? null,
        subjectCN: has ? certName(cert.subject) : null,
        issuer: has ? certName(cert.issuer) : null,
        validTo: has ? cert.valid_to ?? null : null,
        altNames: has && typeof cert.subjectaltname === 'string' ? cert.subjectaltname.split(',').filter(s => s.trim()).length : 0,
      });
    });
    sock.once('error', err => done(err));
  });
}

export const defaultDiagDeps: DiagDeps = {
  lookup: host => dns.lookup(host, { all: true }),
  tcpConnect: defaultTcpConnect,
  tlsProbe: defaultTlsProbe,
  transport: httpsTransport,
  clientFactory: defaultClientFactory,
  env: process.env,
  now: () => Date.now(),
};

// ---------------------------------------------------------------- helpers

export function secondsText(ms: number): string {
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

/** Days from `now` until `validTo` (negative = expired), or null. */
export function daysUntil(validTo: string | null, now: number): number | null {
  if (!validTo) return null;
  const t = Date.parse(validTo);
  return Number.isFinite(t) ? Math.floor((t - now) / 86_400_000) : null;
}

const TLS_HINTS: Record<string, string> = {
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: `The console sent a certificate whose issuer is not trusted here: usually an internal CA (or a missing intermediate on the server). ${CA_FIX}`,
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: `The issuing CA is not trusted here (internal/corporate CA). ${CA_FIX}`,
  UNABLE_TO_GET_ISSUER_CERT: 'The chain is incomplete: the server does not send its intermediate certificate.',
  SELF_SIGNED_CERT_IN_CHAIN: `The chain ends in a self-signed root that is not trusted (private CA or a TLS-inspecting proxy). ${CA_FIX}`,
  DEPTH_ZERO_SELF_SIGNED_CERT: `The console presents a self-signed certificate. ${CA_FIX}`,
  CERT_HAS_EXPIRED: 'The console certificate has expired: renew it on the console.',
  CERT_NOT_YET_VALID: 'The certificate is not valid yet: check the console clock and this host\'s clock.',
};

/** Make any step JSON-safe scalar evidence (drops undefined, stringifies nested values). */
function scalarEvidence(o: Record<string, unknown>): DiagEvidence {
  const out: DiagEvidence = {};
  for (const [k, v] of Object.entries(o)) {
    if (v === undefined) continue;
    if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') out[k] = v;
    else {
      let t: string;
      try { t = JSON.stringify(v) ?? String(v); } catch { t = String(v); }
      out[k] = t.length > 300 ? `${t.slice(0, 300)}…` : t;
    }
  }
  return out;
}

const asObj = (v: unknown): Record<string, unknown> | undefined => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined);

/** host, port (scheme default) and scheme of a URL, or null. */
export function hostPort(raw: string | null): { host: string; port: number; scheme: string } | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return { host: u.hostname.replace(/^\[|\]$/g, ''), port: u.port ? Number(u.port) : u.protocol === 'http:' ? 80 : 443, scheme: u.protocol.replace(/:$/, '') };
  } catch {
    return null;
  }
}

function proxyText(p: ProxyDecision): string {
  if (p.mode === 'proxy') return `${p.proxyVar} ${p.proxy} applies (not in NO_PROXY)`;
  if (p.mode === 'bypassed') return `proxy bypassed (NO_PROXY ${p.bypassedBy})`;
  return 'no proxy configured';
}

export const NULL_RESULT_HINT = 'The console returned null: credentials rejected silently or the RSA key/session did not match. Try the plaintext toggle once; if that logs in, the encryption format is wrong (see HAR login#44: base64 wrapped at 64 chars, PKCS#1 v1.5).';

/** Login trace → flat evidence + excerpt lines (shapes and fingerprints only). */
export function traceEvidence(t: LoginTrace | null | undefined, plaintext: boolean): { evidence: Record<string, unknown>; lines: string[]; authNull: boolean } {
  const evidence: Record<string, unknown> = { loginMode: t?.mode ?? (plaintext ? 'plaintext' : 'encrypted') };
  const lines: string[] = [];
  if (!t) return { evidence, lines, authNull: false };
  evidence.loginAttempts = t.attempts?.length ? t.attempts.join(' → ') : null;
  evidence.ssoDomain = t.ssoDomain ?? null;
  evidence.ssoDomainRaw = t.ssoDomainRaw ?? null;
  evidence.loginHost = t.loginHost ?? null;
  evidence.ssoHostError = t.ssoHostError ?? null;
  evidence.keyFingerprint = t.keyFingerprint ? `sha256:${t.keyFingerprint}` : null;
  evidence.sessionCookieCarried = t.sessionCookieCarried;
  const auth = [...t.steps].reverse().find(s => s.rpc.endsWith('.authenticate'));
  if (auth) {
    Object.assign(evidence, {
      authenticateHttpStatus: auth.httpStatus,
      resultType: auth.resultType,
      resultKeys: auth.resultKeys ? auth.resultKeys.join(', ') : null,
      resultExcerpt: auth.resultExcerpt,
      authenticateCookiesSent: auth.cookiesSent ? auth.cookiesSent.join(', ') : null,
      authenticateContentType: auth.contentType ?? null,
      authenticateBytes: auth.bytes ?? null,
      authenticateBodyKeys: auth.bodyKeys ? auth.bodyKeys.join(', ') : null,
      authenticateBodyExcerpt: auth.bodyExcerpt ?? null,
    });
  }
  for (const s of t.steps) {
    lines.push(`${s.rpc}${s.host ? ` @${s.host}` : ''} → HTTP ${s.httpStatus ?? '?'}${s.bytes !== undefined && s.bytes !== null ? ` ${s.bytes} B` : ''}${s.contentType ? ` ${s.contentType.split(';')[0]}` : ''} · PHPSESSID sent ${s.sessionIdSent ?? 'none'}${s.sessionIdSet ? ` set ${s.sessionIdSet}` : ''} · result ${s.resultType}${s.resultKeys?.length ? ` {${s.resultKeys.join(', ')}}` : ''}${s.bodyKeys?.length && !s.resultKeys?.length ? ` body {${s.bodyKeys.join(', ')}}` : ''}${s.resultExcerpt ? ` · ${s.resultExcerpt.slice(0, 200)}` : s.bodyExcerpt ? ` · ${s.bodyExcerpt.slice(0, 200)}` : ''}`);
  }
  return { evidence, lines, authNull: auth?.resultType === 'null' };
}

/** Throwaway client config (quiet logging; never the shared client). */
export function throwawayConfig(input: ConsoleInput): BitdefenderConfig {
  return {
    baseUrl: input.baseUrl,
    wsUrl: input.wsUrl,
    username: input.username,
    password: input.password,
    mfaSeed: input.mfaSeed,
    tlsInsecure: input.tlsInsecure,
    plaintextLogin: Boolean(input.plaintextLogin),
    // 'none': the throwaway client's RPC error lines would carry console messages outside the Redactor
    debug: { logLevel: 'none' },
  };
}

// ---------------------------------------------------------------- the runner

export interface RunConnectivityOptions {
  signal?: AbortSignal;
  onPlan?: (outline: DiagPlanOutline) => void;
  onStep?: (step: DiagStep) => void;
  /** Local state report built after the chain (SSE `state` before `report`). */
  state?: () => Promise<DiagStateReport>;
  onState?: (state: DiagStateResult) => void;
  deps?: Partial<DiagDeps>;
  stepTimeouts?: Partial<Record<DiagStepKey, number>>;
  totalCapMs?: number;
  /** Extra secret values to scrub (e.g. the shared client's cookies). */
  secrets?: string[];
}

type StepOutcome = Pick<DiagStep, 'status' | 'detail' | 'evidence' | 'hint' | 'excerpt'>;

/** One RPC round trip as an excerpt line (the step is redacted before it is emitted). */
function traceLine(t: RpcTrace): string {
  const c = t.classification;
  const what = c.kind === 'result' ? `result ${c.resultKind}${c.resultKeys ? ` {${c.resultKeys.slice(0, 12).join(', ')}}` : ''}` : c.kind === 'exception' ? `exception ${c.exceptionType ?? ''} code ${String(c.code)} ${c.message ?? ''}` : `${c.kind} ${c.message ?? ''}`;
  const body = (t.request.body as { action?: string; method?: string }) ?? {};
  return `POST ${new URL(t.request.url).pathname} ${body.action ?? ''}.${body.method ?? ''} → ${t.response ? `HTTP ${t.response.status}${t.response.contentType ? ` ${t.response.contentType}` : ''}` : 'no response'} · ${t.ms} ms · ${what}`.trim().slice(0, 400);
}

export async function runConnectivity(plan: ConsolePlan, opts: RunConnectivityOptions = {}): Promise<DiagReport> {
  const deps: DiagDeps = { ...defaultDiagDeps, ...(opts.deps ?? {}) };
  const runSignal = opts.signal ?? new AbortController().signal;
  const started = deps.now();
  const deadline = started + (opts.totalCapMs ?? DIAG_TOTAL_CAP_MS);
  const input = plan.input;
  const redactor = new Redactor(opts.secrets ?? []);
  if (input) {
    redactor.addSecret(input.password);
    redactor.addSecret(Buffer.from(input.password, 'utf8').toString('base64'));
    redactor.addSecret(input.mfaSeed);
  }
  const apiKeyPlan = plan.apiKey ?? null;
  if (apiKeyPlan?.config) {
    redactor.addSecret(apiKeyPlan.config.apiKey);
    redactor.addSecret(Buffer.from(`${apiKeyPlan.config.apiKey}:`).toString('base64'));
  }
  const steps: DiagStep[] = [];
  const emit = (raw: DiagStep): DiagStep => {
    const s = redactor.redact(raw);
    steps.push(s);
    try { opts.onStep?.(s); } catch { /* a listener must not break the run */ }
    return s;
  };

  const base = hostPort(plan.baseUrl);
  const proxy = plan.baseUrl ? proxyFor(plan.baseUrl, deps.env) : proxyFor('', deps.env);
  const target: DiagTarget = {
    url: plan.baseUrl,
    host: base?.host ?? null,
    port: base?.port ?? null,
    scheme: base?.scheme ?? null,
    proxy: proxy.proxy,
    proxyBypassed: proxy.mode === 'bypassed',
    proxyMode: proxy.mode,
  };
  const outline: DiagPlanOutline = {
    steps: [...DIAG_CHAIN, ...(apiKeyPlan ? ['api_key' as const] : [])].map(key => ({ key, label: DIAG_STEP_LABELS[key] })),
    state: typeof opts.state === 'function',
    target: { ...target },
    source: plan.source,
  };
  try { opts.onPlan?.(outline); } catch { /* ignore */ }

  const skipRest = (because: string): void => {
    for (const key of DIAG_CHAIN) {
      if (steps.some(s => s.key === key)) continue;
      emit({ key, label: DIAG_STEP_LABELS[key], status: 'skipped', durationMs: 0, detail: `skipped: ${because}`, skippedBecause: because });
    }
  };
  const finish = async (verdictOverride?: DiagVerdict): Promise<DiagReport> => {
    // The Public API key is independent of the console chain: checked whatever the console did.
    if (apiKeyPlan && !steps.some(s => s.key === 'api_key')) {
      const left = deadline - deps.now();
      if (runSignal.aborted || left <= 0) {
        const because = runSignal.aborted ? 'aborted' : 'run time cap reached';
        emit({ key: 'api_key', label: DIAG_STEP_LABELS.api_key, status: 'skipped', durationMs: 0, detail: `skipped: ${because}`, skippedBecause: because });
      } else {
        emit(await runApiKeyStep(apiKeyPlan, deps, { signal: runSignal, budgetMs: Math.min(opts.stepTimeouts?.api_key ?? API_KEY_STEP_BUDGET_MS, DIAG_STEP_MAX_TIMEOUT_MS, left) }));
      }
    }
    const report = buildReport({ plan, steps, target, outline, started, deps, verdictOverride, redactor });
    if (opts.state && !runSignal.aborted) {
      let st: DiagStateResult;
      try {
        st = redactor.redact(await opts.state());
      } catch (e) {
        st = { unavailable: redactor.redactString(errMsg(e)) || 'the state report failed' };
      }
      report.state = st;
      try { opts.onState?.(st); } catch { /* ignore */ }
    }
    return report;
  };

  // ---- config ------------------------------------------------------------
  const cfgStart = deps.now();
  const keyEvidence = Object.fromEntries(plan.config.map(k => [k.key, k.set ? `set (${k.source})` : k.source === 'default' ? 'unset (default)' : 'unset']));
  const extraCa = deps.env.NODE_EXTRA_CA_CERTS;
  const cfgEvidence: DiagEvidence = scalarEvidence({
    source: plan.source,
    endpoint: plan.baseUrl,
    ...keyEvidence,
    tlsVerify: input ? !input.tlsInsecure : null,
    NODE_EXTRA_CA_CERTS: extraCa ? `${extraCa.slice(0, 160)} (${fs.existsSync(extraCa) ? 'file exists' : 'FILE MISSING'})` : 'unset',
    proxyMode: proxy.mode,
    proxy: proxy.proxy,
    proxyVar: proxy.proxyVar,
    noProxy: proxy.noProxy,
    bypassedBy: proxy.bypassedBy,
    NODE_USE_ENV_PROXY: deps.env.NODE_USE_ENV_PROXY ?? null,
    consoleClientUsesProxy: false,
    wsProbe: input ? input.wsProbe : null,
    streamStart: Boolean(plan.endpointId),
    stepBudgetMs: JSON.stringify(DIAG_STEP_BUDGET_MS),
  });
  if (plan.missing.length) {
    emit({
      key: 'config', label: DIAG_STEP_LABELS.config, status: 'fail', durationMs: deps.now() - cfgStart,
      detail: `not configured: set ${plan.missing.join(', ')}`,
      evidence: cfgEvidence,
      hint: `Set ${plan.missing.join(', ')} (environment, or Docker secrets of the same name under /run/secrets) and restart. Use "Check the form values" on the setup page to validate the values first and generate the configuration.`,
    });
    skipRest('not configured');
    return finish('not_configured');
  }
  const invalid = Object.entries(plan.invalid);
  if (invalid.length || !input || !base) {
    emit({
      key: 'config', label: DIAG_STEP_LABELS.config, status: 'fail', durationMs: deps.now() - cfgStart,
      detail: invalid.length ? `invalid: ${invalid.map(([k, v]) => `${k}: ${v}`).join('; ')}` : 'the console URL does not parse',
      evidence: cfgEvidence,
      hint: 'Fix the listed settings and restart (the configuration generated by the setup page has the right shape).',
    });
    skipRest('config failed');
    return finish();
  }
  const cfgWarn: string[] = [...plan.warnings];
  if (proxy.mode === 'proxy') cfgWarn.push(`${target.host} is not in NO_PROXY: anything that honours ${proxy.proxyVar} (fetch, curl, NODE_USE_ENV_PROXY) would send console traffic through ${proxy.proxy}. The console client connects directly; add the console host (e.g. .${target.host?.split('.').slice(1).join('.') || target.host}) to NO_PROXY.`);
  if (extraCa && !fs.existsSync(extraCa)) cfgWarn.push(`NODE_EXTRA_CA_CERTS points at a file that does not exist (${extraCa.slice(0, 160)}): the extra CA is NOT loaded. Mount the CA secret at exactly that path (Swarm: a bare secret name lands at /run/secrets/<name>).`);
  const cfgParts = plan.config.filter(k => k.set).map(k => `${k.key.replace('BITDEFENDER_', '')} (${k.source})`);
  emit({
    key: 'config', label: DIAG_STEP_LABELS.config, status: cfgWarn.length ? 'warn' : 'ok', durationMs: deps.now() - cfgStart,
    detail: `${cfgParts.join(' · ')} · TLS verify ${input.tlsInsecure ? 'OFF' : 'on'} · ${proxyText(proxy)}`,
    evidence: cfgEvidence,
    ...(cfgWarn.length ? { hint: cfgWarn.join(' ') } : {}),
  });

  /** Run one bounded step; a throw is a fail carrying the cause message. */
  async function runStep(key: DiagStepKey, fn: (signal: AbortSignal, budgetMs: number) => Promise<StepOutcome>, failHint: (err: unknown) => string, budgetOverride?: number, extraOnFail?: () => Record<string, unknown>): Promise<DiagStep> {
    const t0 = deps.now();
    const left = deadline - t0;
    if (left <= 0) {
      return emit({ key, label: DIAG_STEP_LABELS[key], status: 'skipped', durationMs: 0, detail: `skipped: the run is capped at ${secondsText(deadline - started)}`, skippedBecause: 'run time cap reached' });
    }
    const budgetMs = Math.max(1, Math.min(opts.stepTimeouts?.[key] ?? budgetOverride ?? DIAG_STEP_BUDGET_MS[key], DIAG_STEP_MAX_TIMEOUT_MS, left));
    const ctl = new AbortController();
    const timer = setTimeout(() => {
      const e = new Error(`timed out after ${budgetMs} ms`);
      e.name = 'TimeoutError';
      ctl.abort(e);
    }, budgetMs);
    const onRunAbort = () => ctl.abort(abortError(runSignal));
    if (runSignal.aborted) onRunAbort(); else runSignal.addEventListener('abort', onRunAbort, { once: true });
    try {
      const r = await raceAbort(fn(ctl.signal, budgetMs), ctl.signal);
      return emit({ key, label: DIAG_STEP_LABELS[key], durationMs: deps.now() - t0, ...r });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      return emit({
        key, label: DIAG_STEP_LABELS[key], status: 'fail', durationMs: deps.now() - t0,
        detail: `${errMsg(err)}${code && !errMsg(err).includes(code) ? ` (${code})` : ''}`,
        evidence: scalarEvidence({ error: errMsg(err), code: code ?? null, timedOut: (err as Error)?.name === 'TimeoutError', ...(extraOnFail ? extraOnFail() : {}) }),
        hint: failHint(err),
      });
    } finally {
      clearTimeout(timer);
      runSignal.removeEventListener('abort', onRunAbort);
    }
  }
  const aborted = () => runSignal.aborted;
  const stop = (s: DiagStep, because: string): boolean => {
    if (s.status === 'fail' || aborted()) {
      skipRest(aborted() ? 'aborted' : because);
      return true;
    }
    return false;
  };

  const { host, port } = base;
  const tlsVerify = !input.tlsInsecure;

  // ---- dns -----------------------------------------------------------------
  let addresses: Array<{ address: string; family: number }> = [];
  const dnsStep = await runStep('dns', async (signal): Promise<StepOutcome> => {
    if (net.isIP(host)) {
      addresses = [{ address: host, family: net.isIP(host) }];
      return { status: 'ok', detail: `${host} is an IP address (no lookup)`, evidence: { addresses: host } };
    }
    addresses = await raceAbort(deps.lookup(host), signal);
    if (!addresses.length) throw new Error(`${host} resolved to no address`);
    const list = addresses.map(a => a.address);
    const shown = list.slice(0, 3).join(', ') + (list.length > 3 ? `, +${list.length - 3}` : '');
    return { status: 'ok', detail: `${host} → ${shown}`, evidence: { host, addresses: list.join(', '), count: list.length } };
  }, err => networkHint((err as NodeJS.ErrnoException)?.code ?? 'ENOTFOUND', errMsg(err)));
  if (stop(dnsStep, 'DNS failed')) return finish();

  // ---- tcp -----------------------------------------------------------------
  const tcpHost = addresses[0].address;
  const tcpStep = await runStep('tcp', async signal => {
    await deps.tcpConnect({ host: tcpHost, port, signal });
    return { status: 'ok', detail: `${net.isIPv6(tcpHost) ? `[${tcpHost}]` : tcpHost}:${port} connected (direct)`, evidence: { address: tcpHost, port, direct: true } };
  }, err => networkHint((err as NodeJS.ErrnoException)?.code, errMsg(err)));
  if (stop(tcpStep, 'TCP connect failed')) return finish();

  // ---- tls -----------------------------------------------------------------
  const tlsStep = await runStep('tls', async signal => {
    const peer = await deps.tlsProbe({ host, port, servername: net.isIP(host) ? null : host, signal });
    const daysLeft = daysUntil(peer.validTo, deps.now());
    const evidence: DiagEvidence = {
      subject: peer.subjectCN, issuer: peer.issuer, validTo: peer.validTo, daysLeft, altNames: peer.altNames,
      protocol: peer.protocol, authorized: peer.authorized, trustError: peer.authorizationError, hostnameError: peer.hostnameError,
      verify: tlsVerify, extraCaLoaded: Boolean(extraCa),
    };
    const summary = [
      peer.subjectCN ? `CN=${peer.subjectCN}` : 'no subject CN',
      peer.issuer ? `issuer ${peer.issuer}` : 'unknown issuer',
      daysLeft === null ? 'expiry unknown' : daysLeft < 0 ? `expired ${-daysLeft} d ago` : `expires in ${daysLeft} d`,
      peer.protocol ?? 'TLS',
    ].join(' · ');
    const expired = peer.authorizationError === 'CERT_HAS_EXPIRED' || (daysLeft !== null && daysLeft < 0);
    if (expired) {
      return tlsVerify
        ? { status: 'fail', detail: `certificate expired · ${summary}`, evidence, hint: TLS_HINTS.CERT_HAS_EXPIRED }
        : { status: 'warn', detail: `certificate expired (accepted: TLS verification is off) · ${summary}`, evidence, hint: TLS_HINTS.CERT_HAS_EXPIRED };
    }
    if (!peer.authorized || peer.hostnameError) {
      const problem = peer.hostnameError ? `hostname mismatch (${peer.hostnameError})` : `untrusted chain (${peer.authorizationError ?? 'unverified'})`;
      const hint = peer.hostnameError
        ? `The certificate does not cover ${host}: use the hostname the certificate is issued for.`
        : TLS_HINTS[peer.authorizationError ?? ''] ?? `The chain did not verify against Node's roots + NODE_EXTRA_CA_CERTS. ${CA_FIX}`;
      if (!tlsVerify) return { status: 'warn', detail: `${problem}, accepted because BITDEFENDER_TLS_INSECURE is on · ${summary}`, evidence, hint: `${hint} Then turn BITDEFENDER_TLS_INSECURE off again.` };
      return { status: 'fail', detail: `${problem} · ${summary}`, evidence, hint };
    }
    if (daysLeft !== null && daysLeft < DIAG_CERT_WARN_DAYS) {
      return { status: 'warn', detail: summary, evidence, hint: `The certificate expires in ${daysLeft} days: renew it before it does.` };
    }
    if (!tlsVerify) return { status: 'warn', detail: `${summary} · trusted, yet BITDEFENDER_TLS_INSECURE is on`, evidence, hint: 'The chain verifies: turn BITDEFENDER_TLS_INSECURE off.' };
    return { status: 'ok', detail: summary, evidence };
  }, err => networkHint((err as NodeJS.ErrnoException)?.code, errMsg(err)));
  if (stop(tlsStep, 'TLS failed')) return finish();

  // ---- http ----------------------------------------------------------------
  let clockSkewS: number | null = null;
  const httpStep = await runStep('http', async (_signal, budgetMs) => {
    const url = `${input.baseUrl}/`;
    const res: RawResponse = await deps.transport({ method: 'GET', url, headers: { 'User-Agent': BROWSER_UA, Accept: 'text/html,*/*' }, timeoutMs: budgetMs, tlsVerify, direct: true });
    const h = (n: string) => { const v = res.headers[n]; return Array.isArray(v) ? v[0] : v ?? null; };
    const date = h('date');
    const serverDate = date ? Date.parse(date) : NaN;
    clockSkewS = Number.isFinite(serverDate) ? Math.round((deps.now() - serverDate) / 1000) : null;
    const location = h('location');
    const evidence: DiagEvidence = {
      status: res.status, server: h('server'), contentType: h('content-type'),
      redirectTo: location ? (hostPort(location.startsWith('http') ? location : `${input.baseUrl}${location}`)?.host ?? location.slice(0, 80)) : null,
      clockSkewSeconds: clockSkewS,
    };
    const line = `GET / → HTTP ${res.status}${h('server') ? ` (${h('server')})` : ''}`;
    if (clockSkewS !== null && Math.abs(clockSkewS) > DIAG_CLOCK_SKEW_WARN_S) {
      return { status: 'warn', detail: `${line} · clock ${clockSkewS} s off the console`, evidence, hint: `This server's clock differs from the console's by ${clockSkewS} s: TOTP codes may be rejected. Fix NTP on the host.` };
    }
    if (res.status >= 500) return { status: 'warn', detail: `${line} (server error, but reachable)`, evidence, hint: 'The console (or a gateway in front of it) answers with a server error: check the console status.' };
    return { status: 'ok', detail: `${line} (reachable)`, evidence };
  }, err => networkHint((err as NodeJS.ErrnoException)?.code, errMsg(err)));
  // Any HTTP status proves reach; only a transport failure fails this step.
  if (stop(httpStep, 'HTTP request failed')) return finish();

  // ---- auth (HAR login flow, throwaway client) -------------------------------
  const anonJar = new CookieJar({ lang: 'en_US' });
  let tid = 1;
  const anonRpc = async (method: string, budgetMs: number): Promise<RpcTrace> => {
    const t = await rpcCall(deps.transport, {
      baseUrl: input.baseUrl, service: 'CCORE', kind: 'system', action: 'SecurityManager', method, tid: tid++,
      cookieHeader: anonJar.header(), timeoutMs: Math.min(15_000, budgetMs), tlsVerify, direct: true,
    });
    anonJar.absorb(t.setCookieRaw);
    redactor.addCookies(anonJar.toRecord());
    return t;
  };
  let client: ConsoleClient | null = null;
  /** Set by the finally below: anything still running in a timed-out step must not start new work. */
  let runFinished = false;
  let microservicesUrl: string | undefined;
  let rootId: string | undefined;
  let userName: string | null = null;
  try {
    // ---- sso (the host getSsoDomain names does the password step; live it is ANOTHER server) ----
  const ssoStep = await runStep('sso', async (signal, budgetMs) => {
    const t = await anonRpc('getSsoDomain', budgetMs);
    const r = t.classification.kind === 'result' ? asObj(t.parsed)?.result : undefined;
    const domain = typeof r === 'string' ? r : (r && typeof r === 'object' && typeof (r as { domain?: unknown }).domain === 'string') ? (r as { domain: string }).domain : null;
    const ssoHost = domain ? domain.trim().toLowerCase() : null;
    if (!ssoHost || ssoHost === host.toLowerCase()) {
      return { status: 'ok', detail: ssoHost ? `getSsoDomain = ${ssoHost} (the console host itself)` : 'getSsoDomain: none (password step on the console host)', evidence: { ssoDomain: ssoHost, sameHost: true } };
    }
    const ev: DiagEvidence = { ssoDomain: ssoHost, sameHost: false, port: 443 };
    const addrs = net.isIP(ssoHost) ? [{ address: ssoHost, family: net.isIP(ssoHost) }] : await raceAbort(deps.lookup(ssoHost), signal);
    ev.addresses = addrs.map(a => a.address).join(', ') || null;
    if (!addrs.length) return { status: 'fail', detail: `${ssoHost} resolves to no address`, evidence: ev, hint: 'The SSO login host must resolve from this container: check the container DNS.' };
    const t0 = deps.now();
    try {
      await deps.tcpConnect({ host: addrs[0].address, port: 443, signal });
      ev.tcpMs = deps.now() - t0;
    } catch (e) {
      ev.tcpError = errMsg(e);
      return { status: 'fail', detail: `${ssoHost} (${addrs[0].address}:443) not reachable: ${errMsg(e)}`, evidence: ev,
        hint: `The browser logs in on ${ssoHost} (${addrs[0].address}), a different server from the console. This host cannot open 443 to it (firewall/route from the Docker node). Until it can, the client falls back to the plaintext login on the console host.` };
    }
    try {
      const peer = await deps.tlsProbe({ host: ssoHost, port: 443, servername: ssoHost, signal });
      Object.assign(ev, { subject: peer.subjectCN, issuer: peer.issuer, authorized: peer.authorized, trustError: peer.authorizationError ?? null });
    } catch (e) { ev.tlsError = errMsg(e); }
    try {
      const res: RawResponse = await deps.transport({ method: 'GET', url: `https://${ssoHost}/`, headers: { 'User-Agent': BROWSER_UA, Accept: 'text/html,*/*' }, timeoutMs: Math.min(8000, budgetMs), tlsVerify, direct: true });
      ev.httpStatus = res.status;
    } catch (e) { ev.httpError = errMsg(e); }
    const broken = ev.tlsError || ev.httpError;
    return broken
      ? { status: 'fail', detail: `${ssoHost} reachable on 443 but ${ev.tlsError ? `TLS failed: ${ev.tlsError}` : `HTTP failed: ${ev.httpError}`}`, evidence: ev, hint: 'The SSO login host answers the TCP connect but not the request: TLS/SNI or a gateway rule. The client falls back to the plaintext login on the console host.' }
      : { status: 'ok', detail: `${ssoHost} (${addrs[0].address}) reachable · TLS ${ev.authorized ? 'trusted' : 'untrusted'} · HTTP ${ev.httpStatus}`, evidence: ev };
  }, err => networkHint((err as NodeJS.ErrnoException)?.code, errMsg(err)));
  if (aborted()) skipRest('aborted');
  void ssoStep;

  const authStep = await runStep('auth', async (signal, budgetMs) => {
      // runStep stops WAITING on timeout/abort; these checks stop the work too (no late throwaway client).
      const live = () => { if (signal.aborted || runFinished) throw abortError(signal); };
      const lines: string[] = [];
      const pi = await anonRpc('getProductInfo', budgetMs);
      live();
      lines.push(traceLine(pi));
      const piRes = asObj(pi.classification.kind === 'result' ? asObj(pi.parsed)?.result : undefined);
      if (typeof piRes?.microservicesUrl === 'string') microservicesUrl = piRes.microservicesUrl;
      const ev: Record<string, unknown> = {
        productInfo: pi.classification.kind,
        microservicesHost: microservicesUrl ? hostPort(microservicesUrl)?.host ?? null : null,
      };
      if (pi.classification.kind !== 'result') {
        if (pi.response && typeof pi.response.body === 'string') lines.push(`body: ${pi.response.body.slice(0, 300)}`);
        return { status: 'fail', detail: `getProductInfo: ${pi.classification.kind}${pi.response ? ` (HTTP ${pi.response.status})` : ''}`, evidence: scalarEvidence(ev), hint: rpcFailHint(pi, 'getProductInfo'), excerpt: lines.join('\n') };
      }
      const key = await anonRpc('getAuthenticationKey', budgetMs);
      live();
      lines.push(traceLine(key));
      const pem = key.classification.kind === 'result' && typeof asObj(key.parsed)?.result === 'string' && String(asObj(key.parsed)?.result).includes('BEGIN PUBLIC KEY') ? String(asObj(key.parsed)?.result) : undefined;
      let bits: number | null = null;
      if (pem) {
        try { bits = crypto.createPublicKey(pem).asymmetricKeyDetails?.modulusLength ?? null; } catch { bits = null; }
      }
      ev.loginKeyBits = bits;
      if (!pem || bits === null) {
        return { status: 'fail', detail: `getAuthenticationKey: ${pem ? 'the key does not parse' : key.classification.kind}`, evidence: scalarEvidence(ev), hint: pem ? 'The console login key is not a valid RSA public key.' : rpcFailHint(key, 'getAuthenticationKey'), excerpt: lines.join('\n') };
      }
      live();
      client = deps.clientFactory(throwawayConfig(input));
      const c = client;
      let twoFactorRequested = false;
      // Hook the instance's TOTP generator: it is only called when the console asks for 2FA.
      const original = c.generateCurrentTOTP.bind(c);
      c.generateCurrentTOTP = () => {
        twoFactorRequested = true;
        const code = original();
        redactor.addSecret(code);
        return code;
      };
      try {
        c.labelNextLogin?.('setup validation');
        await c.authenticate();
      } catch (e) {
        redactor.addCookies(c.getSessionCookies());
        const f = loginFailure(e, twoFactorRequested, clockSkewS);
        const tr = traceEvidence(c.getLoginTrace?.(), Boolean(input.plaintextLogin));
        Object.assign(ev, tr.evidence);
        lines.push(...tr.lines);
        if (tr.authNull && !twoFactorRequested) f.hint = NULL_RESULT_HINT;
        Object.assign(ev, {
          reason: f.reason,
          twoFactorRequested,
          credentialsAccepted: f.reason === 'totp_rejected' || f.reason === 'two_factor_error' ? true : ['credentials_rejected', 'captcha', 'locked'].includes(f.reason) ? false : null,
          totpAccepted: f.reason === 'totp_rejected' ? false : null,
          ...f.detail,
        });
        lines.push(`client.authenticate(): getProductInfo → getAuthenticationKey → authenticate${twoFactorRequested ? ' → submitTwoFactorCode' : ''} → FAILED`, `error: ${errMsg(e)}`);
        const detail = tr.authNull && !twoFactorRequested
          ? `authenticate returned result:null, so no session and no csrfToken (${String(ev.loginMode)} credentials, PHPSESSID carried: ${ev.sessionCookieCarried === null ? 'unknown' : ev.sessionCookieCarried ? 'yes' : 'NO'})`
          : `${LOGIN_REASON_TEXT[f.reason]}${f.detail.rpc ? ` (${String(f.detail.rpc)})` : ''}`;
        return { status: 'fail', detail, evidence: scalarEvidence(ev), hint: f.hint, excerpt: lines.join('\n') };
      }
      redactor.addCookies(c.getSessionCookies());
      redactor.addSecret(c.getSessionInfo?.().csrfToken ?? null);
      const trOk = traceEvidence(c.getLoginTrace?.(), Boolean(input.plaintextLogin));
      Object.assign(ev, trOk.evidence);
      lines.push(...trOk.lines);
      Object.assign(ev, { twoFactorRequested, credentialsAccepted: true, totpAccepted: twoFactorRequested ? true : null, cookieNames: Object.keys(c.getSessionCookies()).join(', ') });
      lines.push(`client.authenticate(): getProductInfo → getAuthenticationKey → authenticate${twoFactorRequested ? ' → submitTwoFactorCode' : ''} → getUserInfo → csrfToken ${c.getSessionInfo?.().csrfToken ? 'present' : 'absent'}`);
      const u = asObj((await c.makeAuthenticatedRequest('CCORE', 'SecurityManager', 'getUserInfo', {}))?.result);
      lines.push(`CCORE SecurityManager.getUserInfo → ${u ? `user {${Object.keys(u).slice(0, 12).join(', ')}}` : 'no user'}`);
      userName = typeof u?.userName === 'string' ? u.userName : null;
      const role = asObj(u?.role);
      Object.assign(ev, { userName, role: typeof u?.role === 'string' || typeof u?.role === 'number' ? u.role : role?.name ?? null, sessionTimeoutMinutes: asObj(u?.profile)?.sessionTimeout ?? null });
      const notes: string[] = [];
      let status: DiagStepStatus = 'ok';
      let hint: string | undefined;
      try {
        const root = asObj((await c.makeModelRequest('CCORE', 'ProtectedEntitiesEPS', 'getRoot', {}))?.result);
        if (typeof root?._id === 'string') rootId = root._id;
        lines.push(`CCORE ProtectedEntitiesEPS.getRoot → ${root ? `{${Object.keys(root).slice(0, 12).join(', ')}}` : 'null'}`);
        ev.company = typeof root?.name === 'string' ? root.name : null;
      } catch (e) {
        ev.rootError = errMsg(e);
        status = 'warn';
        hint = 'Logged in, but the network root (getRoot) could not be read: the account may lack the "Manage Networks" right.';
      }
      if (!u) {
        status = 'warn';
        hint = 'getUserInfo returned no user right after login: the session may not be usable.';
      }
      if (userName && userName.toLowerCase() !== input.username.toLowerCase()) notes.push(`console reports user "${userName}"`);
      return {
        status,
        detail: `logged in${userName ? ` as ${userName}` : ''} · ${twoFactorRequested ? '2FA: TOTP from the seed accepted' : 'no 2FA prompt (2FA not enforced for this account: the seed was not exercised)'}${notes.length ? ` · ${notes.join(' · ')}` : ''}`,
        evidence: scalarEvidence(ev),
        ...(hint ? { hint } : {}),
        excerpt: lines.join('\n'),
      };
    }, err => /timed out/.test(errMsg(err)) ? 'The login did not finish in time: the console is slow or a step hangs (see the detail).' : loginFailure(err, false, clockSkewS).hint,
    undefined,
    () => { const t = (client as unknown as ConsoleClient | null)?.getLoginTrace?.(); const te = traceEvidence(t, Boolean(input.plaintextLogin)); return { ...te.evidence, loginSteps: te.lines.join(' | ').slice(0, 1500) || null }; });
    if (stop(authStep, 'login failed')) return await finish();

    // ---- probe: one device page ---------------------------------------------
    await runStep('probe', async () => {
      if (!rootId) return { status: 'fail', detail: 'no network root from getRoot, so no device read', hint: 'The account may lack the "Manage Networks" right (getRoot failed).' };
      const c = client as unknown as ConsoleClient;
      const res = await c.makeModelRequest('CEPS', 'ProtectedEntitiesEPS', 'readRecordsNirvana', buildNirvanaPayload(rootId, { limit: 1 }));
      const r = asObj(res?.result);
      const items = Array.isArray(r?.data) ? (r.data as Array<Record<string, unknown>>) : undefined;
      if (!items) return { status: 'fail', detail: 'readRecordsNirvana answered without data[]', evidence: scalarEvidence({ resultKeys: r ? Object.keys(r).slice(0, 20).join(', ') : null }), hint: 'The account may lack rights on Network/Endpoints.' };
      const total = typeof r?.total === 'number' ? r.total : items.length;
      const ev = { total, firstDevice: typeof items[0]?.name === 'string' ? items[0].name : null };
      const excerpt = `CEPS ProtectedEntitiesEPS.readRecordsNirvana {limit:1} → result {${r ? Object.keys(r).slice(0, 12).join(', ') : ''}} · data[0] {${items[0] ? Object.keys(items[0]).slice(0, 20).join(', ') : ''}}`;
      if (total === 0) return { status: 'warn', detail: 'the account sees 0 endpoints', evidence: ev, hint: 'Check the account scope (Accounts > Target) in GravityZone.', excerpt };
      return { status: 'ok', detail: `CEPS readRecordsNirvana → ${total} endpoint${total === 1 ? '' : 's'}`, evidence: ev, excerpt };
    }, () => 'The device list read failed although the login works: see the detail (rights on Network/Endpoints?).');
    if (aborted()) { skipRest('aborted'); return await finish(); }

    // ---- ws ------------------------------------------------------------------
    if (!input.wsProbe) {
      emit({ key: 'ws', label: DIAG_STEP_LABELS.ws, status: 'skipped', durationMs: 0, detail: 'skipped: the socket probe is off (?ws=false)', skippedBecause: 'socket probe disabled' });
    } else {
      await runStep('ws', async () => {
        const configured = input.wsUrl;
        const source = microservicesUrl ? 'getProductInfo.microservicesUrl' : configured ? 'BITDEFENDER_WS_URL' : null;
        const raw = microservicesUrl ?? configured;
        if (!raw) return { status: 'fail', detail: 'no WebSocket URL (no microservicesUrl, no BITDEFENDER_WS_URL)', hint: 'Remote shell and file retrieval cannot work: set BITDEFENDER_WS_URL.' };
        const urls = resolveWsUrls(raw);
        const wsProxy = proxyFor(urls.wss, deps.env);
        const ev: Record<string, unknown> = { source, wssHost: urls.host, proxyMode: wsProxy.mode, bypassedBy: wsProxy.bypassedBy };
        const notes: string[] = [];
        if (microservicesUrl && configured) {
          try {
            const cfgHost = resolveWsUrls(configured).host;
            ev.configuredHost = cfgHost;
            if (cfgHost !== urls.host) notes.push(`BITDEFENDER_WS_URL (${cfgHost}) differs from the discovered host; the client prefers the discovered one`);
          } catch {
            notes.push('BITDEFENDER_WS_URL does not parse; the discovered one is used');
          }
        }
        if (wsProxy.mode === 'proxy') notes.push(`${urls.host} is not in NO_PROXY (the socket connects directly anyway)`);
        const c = client as unknown as ConsoleClient;
        const cookies = c.getSessionCookies();
        const attrs = c.getCookieAttributes?.() ?? {};
        const cookieEvidence = { cookiesForwarded: Object.keys(cookies).join(', ') || null, sessionCookieDomain: attrs.PHPSESSID ? (attrs.PHPSESSID.domain ?? '(host-only)') : null };
        redactor.addCookies(cookies);
        const report = await runWsProbe({
          microservicesUrl: urls.base,
          consoleBaseUrl: input.baseUrl,
          cookies,
          csrfToken: c.getSessionInfo?.().csrfToken ?? null,
          endpointId: plan.endpointId,
          startShell: Boolean(plan.endpointId),
          authCode: () => {
            const code = c.generateCurrentTOTP();
            redactor.addSecret(code);
            return code;
          },
          collectMs: 1000,
          hardCapMs: plan.endpointId ? 15_000 : 8000,
          tlsVerify,
          ioFactory: deps.ioFactory,
        });
        Object.assign(ev, {
          ...cookieEvidence,
          connectOk: report.connect.ok,
          connectMs: report.connect.ms,
          authenticateOk: Boolean(report.authenticate?.ok),
          streamStartOk: report.streamStart ? report.streamStart.ok : null,
          connectError: report.connect.error ?? null,
          authenticateError: report.authenticate?.error ?? null,
          authenticateAck: report.authenticate?.ack !== undefined ? JSON.stringify(report.authenticate.ack).slice(0, 300) : null,
          disconnectReason: report.disconnectReason ?? null,
          serverError: report.serverError ? JSON.stringify(report.serverError).slice(0, 300) : null,
          eventsIn: Object.keys(report.eventsIn).length ? JSON.stringify(report.eventsIn) : null,
          verdict: report.verdict.join(' | ') || null,
        });
        // The raw engine.io frames (both directions, newest last): a server kick is a `41`, a namespace refusal a `44{...}`.
        const frameLines = report.frames.slice(0, 40).map(f => `${String(f.t).padStart(6)} ms ${f.dir === 'send' ? '>' : '<'} ${f.frame}`);
        if (report.framesDropped) frameLines.push(`… ${report.framesDropped} more frame(s)`);
        const excerpt = [`wss://${urls.host}${report.url.path} · cookies ${report.cookieNamesSent.join(', ')}`, `connect ${report.connect.ok ? 'ok' : 'FAILED'} ${report.connect.ms} ms${report.connect.transport ? ` (${report.connect.transport})` : ''}`,
          report.authenticate ? `authenticate → ${report.authenticate.ok ? 'ack' : 'no ack'} ${report.authenticate.ms} ms${report.authenticate.error ? ` ${report.authenticate.error}` : ''}` : 'authenticate not sent',
          ...(report.streamStart ? [`stream-start → ${report.streamStart.ok ? 'ack' : 'no ack'} ${report.streamStart.ms} ms${report.streamStart.error ? ` ${report.streamStart.error}` : ''}`] : []),
          ...(report.disconnectReason ? [`disconnect: ${report.disconnectReason}`] : []),
          ...report.verdict,
          ...(frameLines.length ? ['frames:', ...frameLines] : [])].join('\n').slice(0, 4000);
        if (report.ok) {
          return {
            excerpt,
            status: notes.length ? 'warn' : 'ok',
            detail: `${urls.host}: connect ${report.connect.ms} ms · authenticate ack${report.streamStart ? ` · stream-start ${report.streamStart.ok ? 'ack' : 'no ack'}` : ''}`,
            evidence: scalarEvidence(ev),
            ...(notes.length ? { hint: notes.join('. ') } : {}),
          };
        }
        const connErr = JSON.stringify(report.connect.error ?? '');
        const tlsLike = /self.signed|certificate|CERT_|UNABLE_TO/i.test(connErr) ? ` The error looks like TLS: ${urls.host} needs the same CA trust as the console (NODE_EXTRA_CA_CERTS).` : '';
        const what = !report.connect.ok
          ? `Socket.IO could not connect to ${urls.host} (firewall/proxy to the WebSocket host?).${tlsLike}`
          : !report.authenticate?.ok
            ? (report.serverError
              ? `Connected, then the WebSocket service answered authenticate with "${report.serverError.message ?? 'error'}"${report.serverError.code !== undefined ? ` (code ${report.serverError.code})` : ''} and closed the socket: it does not accept the session behind the forwarded cookies. A session from the plaintext console-host login is accepted by the console RPCs but not by the socket service; the browser's session comes from the SSO host (getSsoDomain). Fix the path to the SSO host (see the 'SSO login host' row) so the encrypted login is used.`
              : report.disconnectReason === 'io server disconnect'
              ? 'Connected, then the WebSocket service closed the socket itself right after authenticate (a `41` frame): it rejected the session behind the forwarded cookies. See the frames in the details.'
              : report.disconnectReason
                ? `Connected, but the socket closed (${report.disconnectReason}) before an authenticate ack arrived. See the frames in the details.`
                : 'Connected, but the authenticate ack was missing: the session cookies were not accepted by the WebSocket service.')
            : 'Authenticated, but stream-start was not acknowledged: the endpoint may be offline or not support remote shell.';
        return { excerpt, status: 'fail', detail: `${urls.host}: ${!report.connect.ok ? 'connect failed' : !report.authenticate?.ok ? (report.serverError ? `authenticate rejected: ${report.serverError.message ?? 'error'}${report.serverError.code !== undefined ? ` (code ${report.serverError.code})` : ''}` : 'no authenticate ack') : 'no stream-start ack'}`, evidence: scalarEvidence(ev), hint: [what, ...notes].join(' ') };
      }, err => networkHint((err as NodeJS.ErrnoException)?.code, errMsg(err)), plan.endpointId ? 20_000 : undefined);
    }
    if (aborted()) skipRest('aborted');
    return await finish();
  } finally {
    runFinished = true;
    // Discard the throwaway session: no logout RPC exists, so just drop cookies/session/sockets.
    const c = client as ConsoleClient | null;
    if (c) {
      try { redactor.addCookies(c.getSessionCookies()); } catch { /* ignore */ }
      try { c.dispose?.(); } catch { /* ignore */ }
    }
  }
}

function buildReport(a: {
  plan: ConsolePlan; steps: DiagStep[]; target: DiagTarget; outline: DiagPlanOutline; started: number; deps: DiagDeps;
  verdictOverride?: DiagVerdict; redactor: Redactor;
}): DiagReport {
  const durationMs = a.deps.now() - a.started;
  const fail = a.steps.find(s => s.status === 'fail');
  const warn = a.steps.find(s => s.status === 'warn');
  const verdict: DiagVerdict = a.verdictOverride ?? (fail ? 'failed' : warn ? 'degraded' : 'healthy');
  const cause = fail ?? warn ?? null;
  const reached = a.steps.some(s => s.key === 'tcp' && s.status === 'ok');
  const where = a.target.host ? `${a.target.host}${a.target.port ? `:${a.target.port}` : ''}` : 'the console';
  const via = a.target.proxyMode === 'bypassed' ? ' direct (NO_PROXY)' : a.target.proxyMode === 'proxy' ? ' direct (not in NO_PROXY)' : ' direct';
  const parts: string[] = [verdict.replace('_', ' ')];
  if (verdict === 'not_configured') parts.push(`set ${a.plan.missing.join(', ')}`);
  else {
    parts.push(`${reached ? 'reached' : 'could not reach'} ${where}${reached ? via : ''}`);
    const auth = a.steps.find(s => s.key === 'auth');
    if (auth?.status === 'ok' || auth?.status === 'warn') parts.push('logged in');
    else if (auth?.status === 'fail') parts.push('login failed');
    const probe = a.steps.find(s => s.key === 'probe');
    if (probe && typeof probe.evidence?.total === 'number') parts.push(`${probe.evidence.total} endpoints`);
  }
  const apiKey = a.steps.find(s => s.key === 'api_key');
  if (apiKey && apiKey.status !== 'skipped') parts.push(apiKey.status === 'fail' ? 'API key failed' : 'API key ok');
  parts.push(secondsText(durationMs));
  return a.redactor.redact({
    source: a.plan.source,
    verdict,
    headline: parts.join(' · '),
    likelyCause: cause ? { step: cause.key, title: `${cause.label}: ${cause.detail}`.slice(0, 300), hint: cause.hint ?? '' } : null,
    target: a.target,
    plan: a.outline,
    steps: a.steps,
    warnings: a.plan.warnings,
    generatedAt: new Date(a.started).toISOString(),
    durationMs,
  });
}

// ---------------------------------------------------------------- legacy shape (POST /setup/api/validate)

export interface LegacyStage { id: string; title: string; status: 'pass' | 'fail' | 'skip'; ms: number; observed: Record<string, unknown>; expected: string; hint: string }
export interface LegacySummary { ok: boolean; pass: number; fail: number; skip: number; failed: string[]; ms: number }

/** The pre-chain `{summary, stages[]}` view of a report, for old /setup/api/validate callers. */
export function legacyView(report: DiagReport): { summary: LegacySummary; stages: LegacyStage[] } {
  const stages: LegacyStage[] = report.steps.map(s => ({
    id: s.key,
    title: s.label,
    status: s.status === 'fail' ? 'fail' : s.status === 'skipped' ? 'skip' : 'pass',
    ms: s.durationMs,
    observed: { ...(s.evidence ?? {}) },
    expected: s.detail,
    hint: s.hint ?? s.skippedBecause ?? '',
  }));
  const summary: LegacySummary = { ok: false, pass: 0, fail: 0, skip: 0, failed: [], ms: report.durationMs };
  for (const s of stages) {
    summary[s.status]++;
    if (s.status === 'fail') summary.failed.push(s.id);
  }
  summary.ok = summary.fail === 0 && stages.find(s => s.id === 'auth')?.status === 'pass';
  return { summary, stages };
}
