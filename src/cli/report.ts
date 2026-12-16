/**
 * `report`: one paste-safe text for a chat or a ticket. It holds the doctor run, the configuration as names and states
 * (no values, also not the non-secret ones), the database files, request / action counts by status, the most recent
 * error-log groups and the MCP usage per tool (counts only). Before it is printed it is scrubbed: every secret value
 * (the redactor every CLI line passes), the configured host names, every URL, e-mail address and the configured
 * account names are replaced; no host name of an endpoint, file path, user name or token is included.
 */
import { DATABASE_FILES } from '../server/data-dir.js';
import { buildInfo } from '../server/build-info.js';
import { dbFacts, hasTable, withDb, type Row } from './db.js';
import { emit, has, type Ctx, type Handler } from './common.js';
import { newOut, type Out } from './output.js';
import { printDoctor, runDoctor, varStates } from './health.js';
import { mcpUsage } from './store.js';

const SECTION = (t: string): string => `\n## ${t}\n`;

function hostOf(v: string | undefined): string | null {
  if (!v) return null;
  try { return new URL(v.trim()).hostname || null; } catch { return null; }
}

/** Scrubs identifying values out of the report text (after the secret redaction). */
export function scrubReport(text: string, ctx: Ctx): string {
  const env = ctx.env;
  const hosts: Array<[string, string]> = [
    ['BITDEFENDER_BASE_URL', 'console'], ['BITDEFENDER_WS_URL', 'websocket'], ['BITDEFENDER_API_URL', 'public-api'], ['ENRICHER_BITDEFENDER_URL', 'public-api'],
    ['MCP_RESOURCE_URL', 'mcp'], ['MCP_ISSUER', 'idp'], ['MCP_JWKS_URL', 'idp'], ['MAIL_BASE_URL', 'dashboard'],
  ];
  let out = ctx.scrub(text);
  const named: Array<[string, string]> = [];
  for (const [k, label] of hosts) { const h = hostOf(env[k]); if (h) named.push([h, `<host:${label}>`]); }
  if (env.SMTP_SERVER?.trim()) named.push([env.SMTP_SERVER.trim(), '<host:smtp>']);
  for (const k of ['BITDEFENDER_USERNAME', 'SMTP_USER_NAME']) if ((env[k] ?? '').trim().length >= 3) named.push([env[k]!.trim(), `<${k.toLowerCase()}>`]);
  // URLs first (their host becomes a class), then the remaining bare names, longest first
  out = out.replace(/\bhttps?:\/\/[^\s"'<>)]+/gi, u => {
    const h = hostOf(u);
    const hit = named.find(([n]) => n === h);
    return `<url ${hit ? hit[1] : h === '127.0.0.1' || h === 'localhost' ? 'loopback' : 'host'}>`;
  });
  for (const [n, label] of named.sort((x, y) => y[0].length - x[0].length)) out = out.split(n).join(label);
  return out.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '<email>');
}

function lines(o: Out): string { const t = o.lines.join('\n'); o.lines = []; return t; }

export async function buildReport(a: Parameters<Handler>[0], ctx: Ctx, now: number): Promise<string> {
  const b = buildInfo(ctx.env);
  const parts: string[] = [`# bdhelper report (paste-safe)\n\ngenerated ${new Date(now).toISOString()} · version ${b.version} · git ${b.gitShort ?? 'unknown'} · image ${b.imageTag ?? 'unknown'} · node ${process.version}`];
  const o = newOut(false);
  printDoctor(o, await runDoctor(a, ctx, has(a, 'quick')), false);
  parts.push(SECTION('doctor'), lines(o));
  parts.push(SECTION('configuration (names and states only)'), varStates(ctx, false).map(v => `${v.area.padEnd(10)} ${v.name.padEnd(36)} ${v.state}${v.source !== '-' ? ` (${v.source})` : ''}`).join('\n'));
  parts.push(SECTION('databases'), DATABASE_FILES.map(d => {
    const x = dbFacts(d.variable, ctx.env);
    if (!x.exists) return `${d.name.padEnd(10)} ${x.note ?? 'no file'}`;
    const rows = Object.values(x.tables).reduce((s, n) => s + Math.max(0, n), 0);
    return `${d.name.padEnd(10)} ${String(x.files.db ?? '?').padStart(12)} B  wal ${String(x.files.wal ?? 0).padStart(10)} B  ${x.journal_mode ?? '?'}  v${x.user_version ?? '?'}  ${Object.keys(x.tables).length} tables  ${rows} rows${x.note ? `  ${x.note}` : ''}`;
  }).join('\n'));
  const counts = (variable: string, table: string, sql: string): string => {
    const r = withDb(variable, ctx.env, db => (hasTable(db, table) ? (db.prepare(sql).all() as Row[]) : null));
    if (!r.value) return `(${r.note ?? `no ${table} table`})`;
    return r.value.map(x => Object.values(x).join(' ')).join(' · ') || 'none';
  };
  parts.push(SECTION('activity'),
    `file requests by status: ${counts('DASHBOARD_DB_PATH', 'file_requests', 'SELECT status, COUNT(*) FROM file_requests GROUP BY status ORDER BY 2 DESC')}`,
    `queue jobs by kind/status: ${counts('QUEUE_DB_PATH', 'jobs', "SELECT kind || '/' || status, COUNT(*) FROM jobs GROUP BY kind, status")}`,
    `actions by status: ${counts('DASHBOARD_DB_PATH', 'pending_actions', 'SELECT status, COUNT(*) FROM pending_actions GROUP BY status ORDER BY 2 DESC')}`);
  const errs = withDb('ERROR_LOG_DB_PATH', ctx.env, db => (hasTable(db, 'error_groups') ? (db.prepare('SELECT severity, source, count, last_seen, title FROM error_groups ORDER BY last_seen DESC LIMIT 10').all() as Row[]) : []));
  parts.push(SECTION('error log: 10 most recent groups'), (errs.value ?? []).map(e => `${String(e.last_seen).slice(0, 19)} ${String(e.severity).padEnd(5)} ${String(e.source).padEnd(8)} x${e.count} ${scrubReport(String(e.title), ctx).slice(0, 140)}`).join('\n') || `(${errs.note ?? 'none'})`);
  let usage: string;
  try {
    const u = mcpUsage(ctx.env, 7, now);
    usage = u.tools.map(t => `${t.tool.padEnd(28)} calls ${t.calls} · errors ${t.errors} · refused ${t.refused} · p50 ${t.p50_ms ?? '-'} ms · users ${t.users}`).join('\n') || 'no calls';
  } catch (e) { usage = `(${(e as Error).message})`; }
  parts.push(SECTION('mcp usage, last 7 days (counts only)'), usage);
  return `${scrubReport(parts.join('\n'), ctx)}\n`;
}

export const report: Handler = async (a, io, o, json, ctx) => {
  const text = await buildReport(a, ctx, (io.now ?? Date.now)());
  if (json) emit(io, o, true, { report: text }, ctx);
  else io.out(text);
  return 0;
};
