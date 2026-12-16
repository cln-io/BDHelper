/**
 * Wiring of the connectivity runner + state report for the routes (/setup/api, /api/diagnose):
 * one object built in src/server/app.ts from the live sources, so both surfaces run exactly
 * the same chain and the same state builder.
 */
import { Redactor } from '../diagnostics/redact.js';
import { processSecrets } from './log-ring.js';
import { planFromEnv, type ConsolePlan, type PlanOptions } from './plan.js';
import { runConnectivity, type DiagDeps, type RunConnectivityOptions } from './runner.js';
import { stateReport, type StateSources } from './state.js';
import type { DiagReport, DiagStateReport, DiagStepKey } from './types.js';

export interface DiagnoseServiceOptions {
  env?: NodeJS.ProcessEnv;
  state?: StateSources;
  deps?: Partial<DiagDeps>;
  stepTimeouts?: Partial<Record<DiagStepKey, number>>;
  totalCapMs?: number;
  /** Live secret values to scrub (the shared client's cookies / csrfToken). */
  secrets?: () => Array<string | null | undefined>;
}

export interface DiagnoseService {
  env: NodeJS.ProcessEnv;
  runningPlan(opts?: PlanOptions): ConsolePlan;
  run(plan: ConsolePlan, hooks?: Pick<RunConnectivityOptions, 'signal' | 'onPlan' | 'onStep' | 'onState'>, withState?: boolean): Promise<DiagReport>;
  state(): Promise<DiagStateReport>;
  /** A redactor with every secret this process knows (env + live session). */
  redactor(): Redactor;
}

export function createDiagnoseService(o: DiagnoseServiceOptions = {}): DiagnoseService {
  const env = o.env ?? process.env;
  const redactor = (): Redactor => {
    const r = new Redactor(processSecrets(env));
    try {
      for (const s of o.secrets?.() ?? []) r.addSecret(s);
    } catch { /* ignore */ }
    return r;
  };
  const state = async (): Promise<DiagStateReport> => redactor().redact(await stateReport(o.state ?? {}));
  return {
    env,
    runningPlan: (opts = {}) => planFromEnv(env, opts),
    run: (plan, hooks = {}, withState = true) => {
      const secrets: string[] = [];
      try {
        for (const s of [...processSecrets(env), ...(o.secrets?.() ?? [])]) if (typeof s === 'string') secrets.push(s);
      } catch { /* ignore */ }
      return runConnectivity(plan, {
        ...hooks,
        deps: { env, ...(o.deps ?? {}) },
        stepTimeouts: o.stepTimeouts,
        totalCapMs: o.totalCapMs,
        secrets,
        ...(withState ? { state } : {}),
      });
    },
    state,
    redactor,
  };
}
