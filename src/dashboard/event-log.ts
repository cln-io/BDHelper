/**
 * Dashboard events → one console line each (JOB_LOG != quiet), from the store's event hook (no second log call
 * at the write sites): request created, status transitions, cancel, content deleted/evicted, downloads, mail.
 * Prefix `[REQUEST <shortid> <host>]`; the queue job's own story uses `[JOB <shortid> <host>]`.
 */
import type { DashboardStore, FileRequest, FileRequestEvent } from './store.js';
import { fmtSize, jobPrefix, jobRedactor, safeToken, shortId, showPath, yn } from '../queue/job-log.js';

const q = (v: unknown, n = 200): string => JSON.stringify(String(v ?? '').slice(0, n));

/** The console line for one event (null = nothing to print). */
export function describeEvent(e: Omit<FileRequestEvent, 'id'>, req: Partial<FileRequest> | null): string {
  const d = (e.detail ?? {}) as Record<string, unknown>;
  const host = safeToken(req?.hostname ?? (d.hostname as string | undefined) ?? '?');
  const who = safeToken(e.actorUsername ?? 'system');
  const job = req?.queueJobId ? ` · job ${shortId(req.queueJobId)}` : '';
  const prefix = jobPrefix(e.requestId, host).replace('[JOB ', '[REQUEST ');
  switch (e.type) {
    case 'created':
      return `🆕 ${prefix} created by ${who} · host ${host} (endpoint ${safeToken(String(d.endpointId ?? '?'))}, online at submit ${yn(d.deviceOnline as boolean | null)}) · path ${showPath(String(d.filePath ?? req?.filePath ?? ''))}${req?.reason ? ` · reason ${q(req.reason)}` : ''} · request ${e.requestId} → queue job ${d.queueJobId ? String(d.queueJobId) : '?'}`;
    case 'status_changed':
      return `🔀 ${prefix} status ${String(d.from ?? '?')} → ${String(d.to ?? '?')}${d.queueStatus ? ` (queue ${String(d.queueStatus)}, attempts ${String(d.attempts ?? '?')})` : ''}${d.reason ? ` · ${String(d.reason)}` : ''}${d.evictReason ? ` · evicted (${String(d.evictReason)})` : ''}${d.error ? ` · error: ${String(d.error).slice(0, 400)}` : ''}${job}`;
    case 'cancelled':
      return `🚫 ${prefix} cancelled by ${who} (was ${String(d.from ?? '?')})${job}`;
    case 'downloaded':
      return `⬇️  ${prefix} downloaded by ${who}: ${fmtSize(Number(d.bytes))} · path ${showPath(req?.filePath ?? '')} · requested by ${safeToken(req?.requestedByUsername ?? '?')}${job}`;
    case 'viewed':
      return `👁️  ${prefix} viewed by ${who}`;
    case 'content_deleted':
      return `🧹 ${prefix} content deleted by ${who} (${String(d.reason ?? 'manual')}, ${fmtSize(d.bytes === null || d.bytes === undefined ? null : Number(d.bytes))}, was ${String(d.from ?? '?')})${job}`;
    case 'notified':
      return `📧 ${prefix} mail sent to the requester (${String(d.status ?? '?')}, try ${String(d.attempt ?? 1)})`;
    case 'mail_failed':
      return `📧 ${prefix} mail FAILED (${String(d.status ?? '?')}) after ${String(d.attempts ?? '?')} tries: ${String(d.error ?? 'unknown error').slice(0, 300)}`;
    case 'quarantine_retrieve':
      return `🛡️  [QUARANTINE ${shortId(String(d.quarantineId ?? e.requestId))} ${host}] retrieval requested by ${who} · archive ${String(d.archiveName ?? '?')} · threat ${q(d.threat ?? '?', 120)} · path ${showPath(String(d.filePath ?? ''))}`;
    case 'quarantine_download':
      return `⬇️  [QUARANTINE ${shortId(String(d.quarantineId ?? e.requestId))} ${host}] archive downloaded by ${who}: ${fmtSize(Number(d.bytes))}${d.sha256 ? ` · sha256 ${String(d.sha256)}` : ''}${d.wrapped ? ' · wrapped in our password ZIP' : ''} · path ${showPath(String(d.filePath ?? ''))}`;
    case 'activity_session_log':
      return `⬇️  [ACTIVITY ${shortId(String(d.streamId ?? e.requestId))}] remote-shell session ${d.format === 'text' ? 'transcript viewed' : 'log downloaded'} by ${who}: ${fmtSize(Number(d.bytes))}${d.sha256 ? ` · sha256 ${String(d.sha256)}` : ''}${d.source === 'console' ? ' · fetched from the console now' : ''}`;
    // Bulk tag editor: ids and counts only (never host or tag names in the console line)
    case 'tags_operation_started':
      return `🏷️  [TAGS ${shortId(String(d.operationId ?? e.requestId.replace(/^tags:op:/, '')))}] operation started by ${who} from a preview: ${String(d.kind ?? '?')}, ${String(d.hosts ?? '?')} host(s), +${String(d.add ?? 0)} / -${String(d.remove ?? 0)} tag(s), ${String(d.addNew ?? 0)} new${d.revertOf ? ` (revert of ${shortId(String(d.revertOf))})` : ''}`;
    case 'tags_operation_state': {
      const c = (d.counts ?? {}) as Record<string, unknown>;
      return `🏷️  [TAGS ${shortId(String(d.operationId ?? e.requestId.replace(/^tags:op:/, '')))}] ${String(d.from ?? '?')} → ${String(d.to ?? '?')} · ok ${String(c.ok ?? 0)}, skipped ${String(c.skipped ?? 0)}, mismatch ${String(c.mismatch ?? 0)}, failed ${String(c.failed ?? 0)}${d.reason ? ` · ${String(d.reason)}` : ''}`;
    }
    case 'tags_operation_cancel':
      return `🚫 [TAGS ${shortId(String(d.operationId ?? e.requestId.replace(/^tags:op:/, '')))}] cancel requested by ${who} (was ${String(d.state ?? '?')})`;
    case 'tags_tag_edited':
      return `🏷️  [TAGS tag ${shortId(String(d.tagId ?? e.requestId.replace(/^tags:tag:/, '')))}] edited by ${who} (name changed ${yn(d.nameChanged as boolean | null)}, description changed ${yn(d.descriptionChanged as boolean | null)})`;
    case 'tags_tag_deleted':
      return `🗑️  [TAGS tag ${shortId(String(d.tagId ?? e.requestId.replace(/^tags:tag:/, '')))}] deleted by ${who}`;
    case 'tags_hostlist_validated':
      return `🏷️  [TAGS host list] validated by ${who}: ${String(d.entries ?? '?')} entries, ${String(d.matched ?? 0)} matched, ${String(d.notFound ?? 0)} not found, ${String(d.ambiguous ?? 0)} ambiguous, ${String(d.duplicates ?? 0)} duplicate, ${String(d.notEligible ?? 0)} not eligible, ${String(d.invalid ?? 0)} invalid`;
    case 'mcp_live_search': {
      const hosts = Array.isArray(d.hosts) ? (d.hosts as unknown[]).map(h => safeToken(String(h))).join(', ') : '?';
      const what = d.phase === 'requested' ? 'requested' : d.phase === 'sent' ? `sent (smartViewId ${safeToken(String(d.smartViewId ?? '?'))})` : `FAILED${d.code ? ` (${safeToken(String(d.code))})` : ''}`;
      return `🔎 [MCP live search] ${what} by ${who} on ${hosts} · sql sha256 ${safeToken(String(d.sql_sha256 ?? '?'))}${d.phase === 'requested' ? ` · sql ${q(d.sql, 300)}` : ''}`;
    }
    case 'mcp_write_action': {
      const t = (d.target ?? {}) as Record<string, unknown>;
      return `✍️  [MCP write action ${shortId(String(d.actionId ?? e.requestId.replace(/^action:/, '')))}] ${safeToken(String(d.actionType ?? '?'))} ${safeToken(String(d.phase ?? '?'))} by ${who} · ${q(t.label, 100)}${d.error ? ` · ${q(d.error, 300)}` : ''}`;
    }
    case 'mcp_tool_call':
      return `🔌 [MCP audit] tool ${safeToken(String(d.tool ?? '?'))} by ${who}: ${safeToken(String(d.outcome ?? '?'))}${d.code ? ` (${safeToken(String(d.code))})` : ''}, ${String(d.ms ?? '?')} ms, args ${safeToken(String(d.args_digest ?? '?'))}`;
    default:
      return `ℹ️  ${prefix} ${String(e.type)} by ${who}`;
  }
}

/** Print every dashboard event; returns the unsubscribe. */
export function attachEventLog(store: DashboardStore, log: (line: string) => void = l => console.log(l)): () => void {
  return store.onEvent(e => {
    void store.getRequest(e.requestId)
      .catch(() => null)
      .then(req => {
        const line = describeEvent(e, req);
        // Events of the MCP tools are marked; dashboard events (via dashboard) print as before
        const mcp = (e.detail as Record<string, unknown> | null)?.via === 'mcp' ? ' · via MCP' : '';
        if (line) log(jobRedactor().redactString(line + mcp));
      })
      .catch(() => undefined);
  });
}
