/**
 * "Who did it" when bdhelper writes through ONE console service account.
 *
 * The console records the service account as the actor of every write this service sends, so the people behind it
 * are written into the console-visible text of the write itself: the first line of an analyst note, the `note` of a
 * status / assignee change (UnifiedIncidents.changeBulkIncidents, the "Notes" box of the console's change dialog).
 *
 *   [bdhelper MCP · proposed by <proposer> · approved by <approver> · action <first 8 of the id> · <proposal time UTC>]
 *   [bdhelper MCP · proposed and approved by <user> · action ... · ...]          (same Authentik uid on both sides)
 *
 * Built server-side only, from the verified identities (MCP token claims at proposal, the Authentik proxy headers at
 * approval), never from model text. Names go through the single-line cleaner with brackets and the field separator
 * removed, so nobody can end the line early or add a field. The time is the PROPOSAL time (action.createdAt): it is
 * fixed, so the confirmation page shows exactly the text the approval sends. A body line that starts like an
 * attribution line ("[bdhelper", "[via bdhelper") loses its bracket and is marked "(quoted)", so the body can never
 * pass for a second attribution line.
 */
import { ownerKey } from './identity.js';
import { cleanLine } from './text.js';
import type { ActionMeta, Approver } from './types.js';

export type { ActionMeta };

export const ATTRIBUTION_TAG = 'bdhelper MCP';

const EMAIL = /^[^\s@]+@[^\s@]+$/;

/** One name for the line: one line, hidden characters gone, no brackets or separators, capped. */
export function attributionName(raw: string | null | undefined, max = 80): string {
  return cleanLine(String(raw ?? '').replace(/[[\]·|]/g, ' '), max).replace(/ {2,}/g, ' ').trim();
}

/** The proposer as a person reads it: display name, else user name (never an e-mail while another is there), else a short token sub. */
export function proposerLabel(p: ActionMeta['proposer']): string {
  for (const c of [p.name, p.username]) {
    const v = attributionName(c);
    if (v && !EMAIL.test(v)) return v;
  }
  const sub = attributionName(p.uid, 200).replace(/ /g, '');
  if (sub) return `user ${sub.slice(0, 8)}`;
  return attributionName(p.username) || 'unknown';
}

/** "2026-12-10 10:00:00 UTC" from an ISO time; "unknown time" when it does not parse. */
function utc(iso: string): string {
  const t = Date.parse(iso);
  return Number.isFinite(t) ? `${new Date(t).toISOString().slice(0, 19).replace('T', ' ')} UTC` : 'unknown time';
}

/** The one attribution line (see the file comment). */
export function attributionLine(meta: ActionMeta, approver: Approver): string {
  const by = attributionName(approver.username) || 'unknown';
  const a = ownerKey({ uid: approver.uid ?? '' });
  const p = ownerKey({ uid: meta.proposer.uid });
  const who = a !== null && p !== null && a === p ? `proposed and approved by ${by}` : `proposed by ${proposerLabel(meta.proposer)} · approved by ${by}`;
  const short = attributionName(meta.id, 64).replace(/ /g, '').slice(0, 8) || 'unknown';
  return `[${ATTRIBUTION_TAG} · ${who} · action ${short} · ${utc(meta.createdAt)}]`;
}

/** A body line that starts like an attribution line loses its bracket and is marked as quoted. */
export function neutraliseBody(text: string): string {
  return text.replace(/^([ \t]*)\[([ \t]*(?:via[ \t]+)?bdhelper)/gimu, '$1(quoted) $2');
}

/** The console-visible text: the attribution line, then the body (neutralised) on the next line(s). */
export function attributedText(meta: ActionMeta, approver: Approver, body: string): string {
  return `${attributionLine(meta, approver)}\n${neutraliseBody(body)}`;
}
