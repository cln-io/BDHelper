/**
 * Wire types of the connectivity diagnosis (src/diagnose): one staged chain
 * config → dns → tcp → tls → http → auth → probe → ws, walked by `runConnectivity`
 * (./runner.ts) from a console plan (./plan.ts), plus the local "why is nothing
 * moving" STATE report (./state.ts). Served as JSON or as SSE (`plan` → `step`… →
 * `state` → `report`) by GET/POST /setup/api/connectivity and GET /api/diagnose/connectivity.
 *
 * The /setup/ page card (src/setup/public/setup.js) renders these shapes as-is.
 */

/** Outcome of one step. */
export type DiagStepStatus = 'ok' | 'warn' | 'fail' | 'skipped';

/** any fail → failed, else any warn → degraded, else healthy; credentials missing → not_configured. */
export type DiagVerdict = 'healthy' | 'degraded' | 'failed' | 'not_configured';

/** The console chain, plus `api_key` (GravityZone Public API key check, appended when a key is configured or posted). */
export type DiagStepKey = 'config' | 'dns' | 'tcp' | 'tls' | 'http' | 'sso' | 'auth' | 'probe' | 'ws' | 'api_key';

/** Scalar evidence only: the card renders it as a `<dl>`, never as nested JSON. */
export type DiagEvidence = Record<string, string | number | boolean | null>;

export interface DiagStep {
  key: DiagStepKey;
  label: string;
  status: DiagStepStatus;
  durationMs: number;
  /** One human line. NEVER a secret value. */
  detail: string;
  evidence?: DiagEvidence;
  /** What to do, when status != ok. */
  hint?: string;
  /** Set exactly when status = skipped. */
  skippedBecause?: string;
  /** Redacted request/response excerpt (auth / probe / ws), shown behind a "details" disclosure. */
  excerpt?: string;
}

/**
 * How the console host is reached according to HTTP(S)_PROXY / NO_PROXY:
 * `proxy` = a proxy applies to it; `bypassed` = a proxy is configured but NO_PROXY exempts it;
 * `none` = no proxy configured. (`disabled` is reserved for a client that turns the proxy off.)
 */
export type DiagProxyMode = 'proxy' | 'bypassed' | 'disabled' | 'none';

export interface DiagTarget {
  url: string | null;
  host: string | null;
  port: number | null;
  scheme: string | null;
  /** The proxy that applies (userinfo stripped), or null. */
  proxy: string | null;
  proxyBypassed: boolean;
  proxyMode: DiagProxyMode;
}

/** Announced before the first step (SSE `plan`, and `report.plan`). */
export interface DiagPlanOutline {
  steps: Array<{ key: DiagStepKey; label: string }>;
  /** A state report follows the chain (SSE `state` before `report`). */
  state: boolean;
  target: DiagTarget;
  /** `running` = this process's configuration; `form` = values posted by the /setup form. */
  source: DiagSource;
}

export type DiagSource = 'running' | 'form';

export interface DiagReport {
  source: DiagSource;
  verdict: DiagVerdict;
  /** "healthy · reached console.example.com:443 direct · 3.2 s" */
  headline: string;
  /** First fail, else first warn. */
  likelyCause: { step: DiagStepKey; title: string; hint: string } | null;
  target: DiagTarget;
  plan: DiagPlanOutline;
  steps: DiagStep[];
  /** Config-level notes (e.g. the stored password does not round-trip as base64). */
  warnings: string[];
  generatedAt: string;
  durationMs: number;
  state?: DiagStateResult;
}

// ---------------------------------------------------------------- state report

/** Severity of one finding, most severe first; `ok` = nothing wrong. */
export type DiagFindingSeverity = 'critical' | 'warning' | 'info' | 'ok';

export interface DiagStateFinding {
  /** Stable machine code (`auth_failing`, `inventory_stale`, …). */
  code: string;
  severity: DiagFindingSeverity;
  title: string;
  /** What it means (facts). */
  detail: string;
  /** What to do. */
  remediation: string;
  evidence?: DiagEvidence;
}

export interface DiagStateLogLine {
  ts: string;
  level: string;
  /** Already redacted. */
  msg: string;
}

/** Messages grouped by shape (ids / hex / numbers collapsed). */
export interface DiagErrorShape {
  shape: string;
  count: number;
  lastSeen: string | null;
  source: string;
}

export interface DiagStateReport {
  /** The top finding's title, or "No problems detected." */
  headline: string;
  severity: DiagFindingSeverity;
  /** The top finding when it is critical / warning. */
  likelyCause: { code: string; title: string; remediation: string } | null;
  findings: DiagStateFinding[];
  errorShapes: DiagErrorShape[];
  recentErrors: DiagStateLogLine[];
  /** Recent events, newest first (last login, last sync, last job completion, …). */
  timeline: DiagStateLogLine[];
  generatedAt: string;
}

/** A state builder that threw: the section shows why instead of vanishing. */
export interface DiagStateUnavailable {
  unavailable: string;
}

export type DiagStateResult = DiagStateReport | DiagStateUnavailable;
