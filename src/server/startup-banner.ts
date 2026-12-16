/**
 * Startup log lines that depend on the configuration (kept out of app.ts so they can be tested).
 * The startup log is for the operator reading `docker service logs`: no endpoint listings (the API is
 * documented at /api-docs), one line per fact.
 */

/** Days as printed: 14, 1.5 (no float noise). */
function days(n: number): string {
  return String(Number.isFinite(n) && n > 0 ? Number(n.toFixed(2)) : n);
}

export interface ConfigSummary {
  port: number;
  baseUrl: string;
  /** BITDEFENDER_* settings that are missing (empty: all four present). */
  missing: string[];
  allowExec: boolean;
  /** The ALLOW_EXEC value as set (undefined: not set). */
  allowExecRaw: string | undefined;
  queueRetryDays: number;
  /** NODE_ENV: CORS is only added by the service in development (otherwise the proxy handles it). */
  nodeEnv: string | undefined;
}

/** The configuration in two lines: where it listens and which console, then credentials / exec / queue / CORS. */
export function configSummaryLines(c: ConfigSummary): string[] {
  const creds = c.missing.length === 0 ? 'credentials present (base URL, username, password, MFA seed)' : `credentials MISSING: ${c.missing.join(', ')}`;
  const exec = `command execution ${c.allowExec ? 'ENABLED' : 'disabled'} (ALLOW_EXEC=${c.allowExecRaw || 'false'})`;
  const cors = c.nodeEnv === 'development' || !c.nodeEnv ? `; CORS open to every origin (NODE_ENV=${c.nodeEnv || 'unset'})` : '';
  return [
    `⚙️  [STARTUP] port ${c.port}, console ${c.baseUrl || '(not set)'}`,
    `⚙️  [STARTUP] ${creds}; ${exec}; queue retry window ${days(c.queueRetryDays)} day(s)${cors}`
  ];
}

/** The last startup line, once the HTTP port is listening. */
export function readyLine(port: number, ms: number): string {
  return `✅ [STARTUP] ready on port ${port} in ${Math.max(0, Math.round(ms))} ms`;
}

/** What starts once the console session is valid (the activity lane only when it is enabled). */
export function backgroundStartLine(activityLane: boolean): string {
  const lanes = activityLane
    ? 'the hostname index, the quarantine lane and the activity lane'
    : 'the hostname index and the quarantine lane';
  return `\n📦 [STARTUP] Console session OK: starting queue workers, ${lanes}`;
}
