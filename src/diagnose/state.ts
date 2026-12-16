/**
 * The STATE report: "why is nothing moving?", from LOCAL state only (no console call beyond
 * the cached session probe the status page already makes):
 *
 *   - console: configured?, shared session state, last login, last login error
 *   - queues (file retrieval, file upload): worker running / last cycle, pending vs processing,
 *     oldest pending job, oldest processing claim, last completion / failure, stored job errors
 *   - inventory lanes: stale, lastError, consecutive failures (the backoff)
 *   - retrieved-content storage quota
 *   - the ring buffer of the last warn/error log lines (./log-ring.ts)
 *
 * `collectStateFacts(sources)` gathers the facts (never throws: a source that fails becomes
 * null plus a note); `buildStateReport(facts)` is PURE: ranked findings {code, severity, title,
 * detail, remediation}, error messages grouped by shape (ids / hex / numbers collapsed), a
 * timeline of recent events and the likely cause.
 */
import type { StorageStats } from '../queue/storage.js';
import type { LogLine } from './log-ring.js';
import type { DiagErrorShape, DiagEvidence, DiagFindingSeverity, DiagStateFinding, DiagStateLogLine, DiagStateReport } from './types.js';

export const SEVERITY_RANK: Record<DiagFindingSeverity, number> = { critical: 0, warning: 1, ok: 2, info: 3 };
export const NO_PROBLEMS = 'No problems detected.';

// ---------------------------------------------------------------- facts

export interface QueueActivityFacts {
  oldestPendingAt: string | null;
  nextAttemptAt?: string | null;
  oldestProcessingClaimAt: string | null;
  lastCompletedAt: string | null;
  lastFailedAt: string | null;
  recentErrors: Array<{ status: string; error: string; at: string | null }>;
}

export interface QueueFacts {
  name: string;
  worker: { running: boolean; intervalMs: number | null; cycleInProgress: boolean; lastCycleAt: string | null; nextCycleAt: string | null } | null;
  stats: { pendingJobs: number; processingJobs: number; completedJobs: number; failedJobs: number; expiredJobs: number; storedInConsoleJobs?: number; cancelledJobs?: number } | null;
  activity: QueueActivityFacts | null;
}

export interface InventoryLaneFacts {
  lastStartedAt: string | null;
  lastFinishedAt: string | null;
  lastOkAt: string | null;
  lastError: string | null;
  running: boolean;
  nextRunAt: string | null;
  consecutiveFailures?: number;
  rowsSeen?: number | null;
}

export interface InventoryFacts {
  enabled: boolean;
  /** 'public-api' | 'console' (absent: console). */
  source?: string;
  /** The lanes never start (no usable source). Absent: idle exactly when the console is not configured. */
  idle?: boolean;
  sourceProblem?: string | null;
  stale: boolean;
  lastSyncAt: string | null;
  counts?: { total: number };
  lanes: Record<string, InventoryLaneFacts>;
  config?: { refreshMin?: number };
}

export interface StateFacts {
  now: number;
  startedAt: string | null;
  console: {
    configured: boolean;
    missing: string[];
    session: 'ok' | 'pending2fa' | 'none' | null;
    sessionError: string | null;
    lastAuthAt: string | null;
    lastAuthError: { at: string; message: string } | null;
    /** The boot-gate login (app.loginAndStartBackgroundWork): scheduled work starts only after it succeeds. */
    bootLogin?: { at: string; ok: boolean; error: string | null; trigger: string; backgroundStarted: boolean; pending?: boolean; via?: 'login' | 'resumed'; deviceRemembered?: boolean; deviceStored?: boolean } | null;
    /** The login circuit breaker: set after a credential rejection until "Retry login" / restart. */
    loginBlock?: { since: string; reason: string } | null;
  };
  queues: QueueFacts[];
  inventory: InventoryFacts | null;
  storage: StorageStats | null;
  logs: LogLine[];
  /** Sources that could not be read (named, with the reason). */
  notes: string[];
}

// ---------------------------------------------------------------- shapes

/** Collapse the variable parts of a message so identical failures group: ids, hex, IPs, numbers. */
export function errorShape(msg: string): string {
  return String(msg)
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<uuid>')
    .replace(/\b\d{4}-\d{2}-\d{2}[T ][\d:.]+Z?\b/g, '<time>')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, '<ip>')
    .replace(/\b(?=[0-9a-f]*\d)[0-9a-f]{8,}\b/gi, '<id>')
    .replace(/<redacted:len=\d+>/g, '<redacted>')
    .replace(/\d+/g, 'N')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 160);
}

export function groupShapes(items: Array<{ msg: string; at: string | null; source: string }>, limit = 10): DiagErrorShape[] {
  const by = new Map<string, DiagErrorShape>();
  for (const it of items) {
    if (!it.msg) continue;
    const shape = errorShape(it.msg);
    const key = `${it.source}\u0000${shape}`;
    const cur = by.get(key);
    if (cur) {
      cur.count++;
      if (it.at && (!cur.lastSeen || it.at > cur.lastSeen)) cur.lastSeen = it.at;
    } else by.set(key, { shape, count: 1, lastSeen: it.at, source: it.source });
  }
  return [...by.values()].sort((a, b) => b.count - a.count || String(b.lastSeen).localeCompare(String(a.lastSeen))).slice(0, limit);
}

// ---------------------------------------------------------------- builder

const t = (iso: string | null | undefined): number | null => {
  if (!iso) return null;
  const n = Date.parse(iso);
  return Number.isFinite(n) ? n : null;
};

export function ago(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 90) return `${s} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172_800) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86_400)} d`;
}

const MIN = 60_000;
const HOUR = 60 * MIN;

/** Facts → ranked findings, shapes, timeline. Pure. */
export function buildStateReport(f: StateFacts): DiagStateReport {
  const now = f.now;
  const since = (iso: string | null | undefined) => { const x = t(iso); return x === null ? null : now - x; };
  const findings: DiagStateFinding[] = [];
  const add = (code: string, severity: DiagFindingSeverity, title: string, detail: string, remediation: string, evidence?: DiagEvidence) =>
    findings.push({ code, severity, title, detail, remediation, ...(evidence && Object.keys(evidence).length ? { evidence } : {}) });
  const c = f.console;
  const bootAt = t(f.startedAt);
  /** An event that happened before this process started: stale, from a previous configuration/run. */
  const beforeBoot = (iso: string | null | undefined) => { const x = t(iso); return x !== null && bootAt !== null && x < bootAt; };
  const staleNote = (iso: string | null | undefined) => (beforeBoot(iso) ? ` (STALE: from before this process started ${ago(now - (bootAt as number))} ago, not a current problem)` : '');
  const gateClosed = Boolean(c.configured && c.bootLogin && !c.bootLogin.backgroundStarted);

  // ---- console
  if (c.loginBlock) {
    add('login_blocked', 'critical', 'Console login is blocked after a credential rejection', `${ago(since(c.loginBlock.since) ?? 0)} ago the console rejected the credentials (${errorShape(c.loginBlock.reason)}). No further login is attempted, so the account does not get locked and nothing that needs the console moves.`,
      'Fix the username / password / MFA seed (check them with "Check the form values" on the setup page), update the secrets, then "Retry login & start jobs" on the setup page or restart.', { since: c.loginBlock.since });
  }
  if (c.configured && c.bootLogin && c.bootLogin.pending && !c.bootLogin.backgroundStarted) {
    add('boot_login_pending', 'info', 'The boot login is still running', `The ${c.bootLogin.trigger} login started ${ago(since(c.bootLogin.at) ?? 0)} ago (password step, 2FA, remote-shell probe). Queue workers and the hostname index start when it succeeds.`, 'Wait for it; the status refreshes by itself.', { at: c.bootLogin.at });
  }
  if (c.configured && c.bootLogin && !c.bootLogin.pending && !c.bootLogin.ok && !c.bootLogin.backgroundStarted) {
    add('boot_login_failed', 'critical', 'The boot login failed: scheduled work has not started', `The ${c.bootLogin.trigger} login ${ago(since(c.bootLogin.at) ?? 0)} ago failed: ${errorShape(c.bootLogin.error ?? '')}. The queue workers and the hostname index stay stopped until a login succeeds (boot gate).`,
      'Run "Check the running configuration" (the Login row names the failing step), fix the configuration, then "Retry login & start jobs" on the setup page.', { at: c.bootLogin.at, trigger: c.bootLogin.trigger });
  }
  if (!c.configured) {
    const apiIndex = f.inventory?.source === 'public-api' && f.inventory.idle === false;
    add('console_not_configured', 'critical', 'The console is not configured', `Missing ${c.missing.join(', ') || 'console settings'}: console routes answer 503 and the queue workers${apiIndex ? ' stay idle (the hostname index still syncs from the Public API)' : ' and inventory sync stay idle'}.`,
      'Open the setup page, check the values with "Check the form values", then set the generated secrets and restart.', { missing: c.missing.join(', ') || null });
  } else {
    const errAt = t(c.lastAuthError?.at);
    const okAt = t(c.lastAuthAt);
    if (c.lastAuthError && errAt !== null && (okAt === null || errAt > okAt) && !findings.some(x => x.code === 'login_blocked' || x.code === 'boot_login_failed')) {
      add('auth_failing', 'critical', 'Console login is failing', `Last login attempt failed ${ago(now - errAt)} ago${okAt ? `; last successful login ${ago(now - okAt)} ago` : '; no successful login in this process'}: ${errorShape(c.lastAuthError.message)}`,
        'Run "Check the running configuration": the Login row says whether the password, the TOTP code (MFA seed / clock) or the account (captcha, lock) is the problem.',
        { lastAuthErrorAt: c.lastAuthError.at, lastAuthAt: c.lastAuthAt });
    }
    if (c.sessionError) {
      add('session_probe_failed', 'warning', 'The session check against the console failed', `getUserInfo probe: ${errorShape(c.sessionError)}`,
        'The console may be unreachable from the server: run the connectivity check (DNS / TCP / TLS rows).');
    } else if (c.session === 'pending2fa') {
      add('session_pending_2fa', 'warning', 'The shared session is waiting for 2FA', 'The console accepted the password but the 2FA step did not complete.', 'Check the MFA seed and the server clock (connectivity check, Login and HTTP rows).');
    } else if (c.session === 'none' && !findings.some(x => x.code === 'auth_failing')) {
      add('no_session', 'info', 'No console session right now', okAt ? `Last login ${ago(now - okAt)} ago; the session expired or was not needed since.` : 'No login in this process yet.', 'Nothing to do: routes and workers log in on demand.');
    }
  }

  // ---- queues
  for (const q of f.queues) {
    const w = q.worker;
    const st = q.stats;
    const act = q.activity;
    const pending = st?.pendingJobs ?? 0;
    const processing = st?.processingJobs ?? 0;
    const qev: DiagEvidence = {
      pending, processing, failed: st?.failedJobs ?? null, completed: st?.completedJobs ?? null,
      workerRunning: w ? w.running : null, lastCycleAt: w?.lastCycleAt ?? null, oldestPendingAt: act?.oldestPendingAt ?? null,
    };
    if (w && !w.running) {
      if (gateClosed) add(`${slug(q.name)}_worker_idle`, 'info', `${q.name} worker idle (boot gate: no console session yet)`, `${pending} pending job(s) wait until a console login succeeds.`, 'See the login finding above; "Retry login & start jobs" on the setup page starts the workers once the login works.', qev);
      else if (!c.configured) add(`${slug(q.name)}_worker_idle`, 'info', `${q.name} worker idle (console not configured)`, `${pending} pending job(s) wait until the console is configured.`, 'Configure the console (see above) and restart.', qev);
      else add(`${slug(q.name)}_worker_stopped`, pending > 0 ? 'critical' : 'warning', `${q.name} worker is not running`, `${pending} pending job(s) and nothing picks them up.`, 'Restart the service; check the log for "Worker start failed".', qev);
    } else if (w && w.running) {
      const lastCycleAge = since(w.lastCycleAt);
      const limit = Math.max(3 * (w.intervalMs ?? 30_000), 5 * MIN);
      if (!w.cycleInProgress && (lastCycleAge === null || lastCycleAge > limit)) {
        add(`${slug(q.name)}_worker_stalled`, 'warning', `${q.name} worker has not cycled recently`, lastCycleAge === null ? 'The worker timer is set but no cycle ran yet.' : `Last cycle ${ago(lastCycleAge)} ago (interval ${Math.round((w.intervalMs ?? 30_000) / 1000)} s).`, 'Look for "Worker cycle error" in the recent errors; restart if it persists.', qev);
      }
    }
    const claimAge = since(act?.oldestProcessingClaimAt);
    if (processing > 0 && claimAge !== null && claimAge > 30 * MIN) {
      add(`${slug(q.name)}_job_stuck`, 'warning', `A ${q.name.toLowerCase()} job has been processing for ${ago(claimAge)}`, `${processing} job(s) in processing; the oldest claim is ${ago(claimAge)} old.`, 'Stale claims return to pending automatically after the stale window; a transfer may be hanging on the remote shell.', qev);
    }
    const pendAge = since(act?.oldestPendingAt);
    if (pending > 0 && pendAge !== null && (!w || w.running)) {
      add(`${slug(q.name)}_pending`, pendAge > 24 * HOUR ? 'warning' : 'info', `${pending} ${q.name.toLowerCase()} job(s) pending, oldest ${ago(pendAge)}`,
        `Jobs wait for offline hosts and retry with backoff until they expire${act?.nextAttemptAt ? `; next attempt ${act.nextAttemptAt}` : ''}.`,
        pendAge > 24 * HOUR ? 'Check the job errors below: a host that never comes online, or a login problem, keeps jobs pending.' : 'Normal while hosts are offline.', qev);
    }
    const failAge = since(act?.lastFailedAt);
    if (failAge !== null && failAge < 24 * HOUR) {
      const top = groupShapes((act?.recentErrors ?? []).filter(e => e.status === 'failed' || e.status === 'expired').map(e => ({ msg: e.error, at: e.at, source: q.name })), 1)[0];
      add(`${slug(q.name)}_jobs_failing`, 'warning', `${q.name} jobs failed in the last 24 h`, `Last failure ${ago(failAge)} ago${top ? `; most common: ${top.count}× ${top.shape}` : ''}.`, 'See the error shapes; "Path does not exist" is the user\'s path, login/WebSocket errors are configuration.', qev);
    }
  }

  // ---- inventory
  const inv = f.inventory;
  if (inv) {
    if (!inv.enabled) {
      add('inventory_disabled', 'info', 'The hostname index is disabled', 'Hostname lookups go to the console directly.', 'Nothing to do unless you expect INVENTORY_ENABLED=true.');
    } else if (inv.idle ?? (!c.configured && inv.source !== 'public-api')) {
      if (inv.source === 'public-api') {
        add('inventory_idle', 'warning', 'The hostname index is idle (Public API not configured)', inv.sourceProblem || 'INVENTORY_SOURCE=public-api, but no usable BITDEFENDER_API_KEY / BITDEFENDER_API_URL.',
          'Set BITDEFENDER_API_KEY (and BITDEFENDER_API_URL) or INVENTORY_SOURCE=auto, then restart. "Test API key" on the setup page checks the key first.');
      } else {
        add('inventory_idle', 'info', 'The hostname index is idle (console not configured)', 'No sweep runs until the console is configured.', 'Configure the console and restart, or set BITDEFENDER_API_KEY to fill the index from the GravityZone Public API without the console login.');
      }
    } else {
      for (const [lane, l] of Object.entries(inv.lanes)) {
        const okAt = t(l.lastOkAt);
        const finAt = t(l.lastFinishedAt);
        const failing = Boolean(l.lastError) && (okAt === null || (finAt !== null && finAt > okAt));
        if (failing) {
          const stale = beforeBoot(l.lastFinishedAt);
          add(`inventory_${lane}_failing`, stale ? 'info' : lane === 'endpoints' ? 'warning' : 'info', stale ? `Inventory ${lane} lane failed before this boot (stale)` : `Inventory ${lane} lane is failing`,
            `${l.consecutiveFailures ? `${l.consecutiveFailures} failed run(s) in a row; ` : ''}last error: ${errorShape(l.lastError as string)}${staleNote(l.lastFinishedAt)}${l.nextRunAt ? `; next try ${l.nextRunAt}` : ''}.`,
            stale ? (gateClosed ? 'The lanes have not run in this process (boot gate). The error disappears after the next successful sweep.' : 'The lanes have not run again since; the error disappears after the next successful sweep.') : 'A login or network error here is the same problem as the connectivity check shows; fix that first.',
            { lastOkAt: l.lastOkAt, lastFinishedAt: l.lastFinishedAt, consecutiveFailures: l.consecutiveFailures ?? null, nextRunAt: l.nextRunAt });
        }
      }
      if (inv.stale) {
        const age = since(inv.lastSyncAt);
        add('inventory_stale', 'warning', inv.lastSyncAt ? `The hostname index is stale (last good sweep ${ago(age ?? 0)} ago)` : 'The hostname index has never completed a sweep',
          `${inv.counts?.total ?? 0} hosts indexed; lookups fall back to the console while stale.`,
          inv.lanes.endpoints?.running ? 'A sweep is running now: wait for it.' : gateClosed ? 'No sweep runs until the boot login succeeds (see the login finding).' : 'See the inventory lane error; POST /api/inventory/sync {lane:"endpoints"} runs a sweep now.',
          { lastSyncAt: inv.lastSyncAt, total: inv.counts?.total ?? null });
      }
    }
  }

  // ---- storage
  const sg = f.storage;
  if (sg && typeof sg.percent === 'number') {
    const ev: DiagEvidence = { usedBytes: sg.usedBytes, quotaBytes: sg.quotaBytes, percent: sg.percent, jobsWithContent: sg.jobsWithContent };
    if (sg.percent >= 95) add('storage_quota', 'critical', `Retrieved-content storage is ${sg.percent} % full`, 'New retrievals evict the oldest stored files (or fail when one file exceeds the quota).', 'Raise STORAGE_QUOTA_BYTES, lower STORAGE_RETENTION_DAYS, or delete stored content; then POST /api/queue/maintenance/vacuum.', ev);
    else if (sg.percent >= 80) add('storage_quota', 'warning', `Retrieved-content storage is ${sg.percent} % full`, 'Eviction starts at the quota.', 'Plan more quota or a shorter retention.', ev);
  }

  // ---- recent log errors
  const recentErr = f.logs.filter(l => l.level === 'error' && (since(l.ts) ?? Infinity) < 15 * MIN);
  if (recentErr.length) {
    const top = groupShapes(recentErr.map(l => ({ msg: l.msg, at: l.ts, source: 'log' })), 1)[0];
    add('recent_log_errors', 'info', `${recentErr.length} error line(s) logged in the last 15 min`, top ? `Most common: ${top.count}× ${top.shape}` : '', 'See "Recent errors".');
  }

  for (const n of f.notes) add('source_unavailable', 'info', 'Part of the state could not be read', n, 'The rest of the report is still valid.');

  if (!findings.some(x => x.severity === 'critical' || x.severity === 'warning')) {
    add('all_clear', 'ok', NO_PROBLEMS, 'Console session, workers, inventory and storage look healthy from local state.', 'If something still does not move, run the connectivity check.');
  }

  const ranked = findings.map((x, i) => ({ x, i })).sort((a, b) => SEVERITY_RANK[a.x.severity] - SEVERITY_RANK[b.x.severity] || a.i - b.i).map(y => y.x);
  const top = ranked[0];

  // ---- shapes
  const shapeItems: Array<{ msg: string; at: string | null; source: string }> = [];
  if (c.lastAuthError) shapeItems.push({ msg: c.lastAuthError.message, at: c.lastAuthError.at, source: 'auth' });
  if (inv) for (const [lane, l] of Object.entries(inv.lanes)) if (l.lastError) shapeItems.push({ msg: l.lastError, at: l.lastFinishedAt, source: `inventory.${lane}` });
  for (const q of f.queues) for (const e of q.activity?.recentErrors ?? []) shapeItems.push({ msg: e.error, at: e.at, source: `queue.${slug(q.name)}` });
  for (const l of f.logs) shapeItems.push({ msg: l.msg, at: l.ts, source: `log.${l.level}` });

  // ---- timeline (newest first)
  const tl: DiagStateLogLine[] = [];
  const ev = (ts: string | null | undefined, level: string, msg: string) => { if (ts && t(ts) !== null) tl.push({ ts, level, msg }); };
  ev(f.startedAt, 'info', 'server started');
  if (c.bootLogin) ev(c.bootLogin.at, c.bootLogin.ok ? 'info' : 'error', c.bootLogin.ok ? (c.bootLogin.via === 'resumed' ? `${c.bootLogin.trigger}: console session resumed from the data volume (no login sent), scheduled work started` : `${c.bootLogin.trigger} login ok: scheduled work started`) + (typeof c.bootLogin.deviceRemembered === 'boolean' ? ` · device remembered: ${c.bootLogin.deviceRemembered ? (c.bootLogin.deviceStored ? 'yes (stored)' : 'yes') : 'no'}` : '') : `${c.bootLogin.trigger} login failed: ${errorShape(c.bootLogin.error ?? '')}`);
  if (c.loginBlock) ev(c.loginBlock.since, 'error', `login blocked: ${errorShape(c.loginBlock.reason)}`);
  ev(c.lastAuthAt, 'info', 'console login succeeded');
  if (c.lastAuthError) ev(c.lastAuthError.at, 'error', `console login failed: ${errorShape(c.lastAuthError.message)}`);
  if (inv) for (const [lane, l] of Object.entries(inv.lanes)) {
    ev(l.lastOkAt, 'info', `inventory ${lane} run ok${typeof l.rowsSeen === 'number' ? ` (${l.rowsSeen} rows)` : ''}`);
    if (l.lastError && l.lastFinishedAt !== l.lastOkAt) ev(l.lastFinishedAt, 'warn', `inventory ${lane} run failed: ${errorShape(l.lastError)}`);
  }
  for (const q of f.queues) {
    ev(q.worker?.lastCycleAt, 'info', `${q.name} worker cycle`);
    ev(q.activity?.lastCompletedAt, 'info', `${q.name} job completed`);
    ev(q.activity?.lastFailedAt, 'warn', `${q.name} job failed / expired`);
  }
  ev(sg?.lastSweepAt ?? null, 'info', 'storage sweep');
  tl.sort((a, b) => (t(b.ts) ?? 0) - (t(a.ts) ?? 0));

  return {
    headline: top ? top.title : NO_PROBLEMS,
    severity: top ? top.severity : 'ok',
    likelyCause: top && (top.severity === 'critical' || top.severity === 'warning') ? { code: top.code, title: top.title, remediation: top.remediation } : null,
    findings: ranked,
    errorShapes: groupShapes(shapeItems, 12),
    recentErrors: f.logs.slice().reverse().map(l => ({ ts: l.ts, level: l.level, msg: l.msg })),
    timeline: tl.slice(0, 30),
    generatedAt: new Date(now).toISOString(),
  };
}

function slug(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
}

// ---------------------------------------------------------------- collection

interface QueueLike {
  getStats(): Promise<QueueFacts['stats'] & object>;
  getWorkerState(): { running: boolean; intervalMs?: number | null; cycleInProgress?: boolean; lastCycleAt: Date | null; nextCycleAt: Date | null };
  getActivity?(): Promise<QueueActivityFacts>;
}

export interface StateSources {
  startedAt?: Date;
  now?: () => number;
  console?: {
    isConfigured: () => boolean;
    missing?: () => string[];
    /** Cached session probe (dashboard/status createSessionProbe). */
    probe?: () => Promise<{ session: string; error?: string }>;
    lastAuthAt?: () => Date | null;
    lastAuthError?: () => { at: Date; message: string } | null;
    bootLogin?: () => { at: string; ok: boolean; error: string | null; trigger: string; backgroundStarted: boolean; pending?: boolean; via?: 'login' | 'resumed'; deviceRemembered?: boolean; deviceStored?: boolean } | null;
    loginBlock?: () => { since: Date; reason: string } | null;
  };
  queues?: Array<{ name: string; queue: QueueLike }>;
  inventory?: () => Promise<InventoryFacts>;
  storage?: () => Promise<StorageStats>;
  logs?: () => LogLine[];
}

const iso = (d: Date | null | undefined): string | null => (d instanceof Date && !Number.isNaN(d.getTime()) ? d.toISOString() : null);
const msgOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Gather the facts; never throws (a failing source is null + a note). */
export async function collectStateFacts(src: StateSources): Promise<StateFacts> {
  const notes: string[] = [];
  const safe = async <T>(name: string, fn: (() => Promise<T>) | undefined): Promise<T | null> => {
    if (!fn) return null;
    try {
      return await fn();
    } catch (e) {
      notes.push(`${name}: ${msgOf(e)}`);
      return null;
    }
  };
  const configured = (() => { try { return src.console?.isConfigured() ?? true; } catch { return true; } })();
  const probe = configured ? await safe('session probe', src.console?.probe) : null;
  const queues: QueueFacts[] = await Promise.all((src.queues ?? []).map(async ({ name, queue }) => {
    let worker: QueueFacts['worker'] = null;
    try {
      const w = queue.getWorkerState();
      worker = { running: w.running, intervalMs: w.intervalMs ?? null, cycleInProgress: Boolean(w.cycleInProgress), lastCycleAt: iso(w.lastCycleAt), nextCycleAt: iso(w.nextCycleAt) };
    } catch (e) {
      notes.push(`${name} worker: ${msgOf(e)}`);
    }
    const [stats, activity] = await Promise.all([
      safe(`${name} stats`, () => queue.getStats()),
      safe(`${name} activity`, queue.getActivity ? () => (queue.getActivity as () => Promise<QueueActivityFacts>)() : undefined),
    ]);
    return { name, worker, stats, activity };
  }));
  const [inventory, storage] = await Promise.all([safe('inventory', src.inventory), safe('storage', src.storage)]);
  let lastAuthError: StateFacts['console']['lastAuthError'] = null;
  try {
    const e = src.console?.lastAuthError?.();
    if (e) lastAuthError = { at: iso(e.at) ?? new Date().toISOString(), message: e.message };
  } catch { /* ignore */ }
  let lastAuthAt: string | null = null;
  try { lastAuthAt = iso(src.console?.lastAuthAt?.() ?? null); } catch { /* ignore */ }
  const session = probe ? (probe.session === 'ok' || probe.session === 'pending2fa' ? probe.session : 'none') : null;
  return {
    now: (src.now ?? Date.now)(),
    startedAt: iso(src.startedAt ?? null),
    console: {
      configured,
      missing: (() => { try { return src.console?.missing?.() ?? []; } catch { return []; } })(),
      session,
      sessionError: probe?.error ?? null,
      lastAuthAt,
      lastAuthError,
      bootLogin: (() => { try { return src.console?.bootLogin?.() ?? null; } catch { return null; } })(),
      loginBlock: (() => { try { const b = src.console?.loginBlock?.(); return b ? { since: iso(b.since) ?? new Date().toISOString(), reason: b.reason } : null; } catch { return null; } })(),
    },
    queues,
    inventory,
    storage,
    logs: (() => { try { return src.logs?.() ?? []; } catch { return []; } })(),
    notes,
  };
}

export async function stateReport(src: StateSources): Promise<DiagStateReport> {
  return buildStateReport(await collectStateFacts(src));
}
