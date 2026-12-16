/**
 * Dashboard harness: a fake GravityZone console for the bulk tag editor (src/tags), kept out of
 * dashboard-harness.ts so both files can change independently. Invented values only.
 *
 * It copies the harness hostname index (hosts with their tag ids) and tag catalogue at start, then answers the
 * engine's calls: assignTags / unassignTags / updateRecords / removeRecords / getTagById / checkIfTagNameIsUnique /
 * readRecords / readRecordsNirvana (name prefix and gzTags filters). Switches (environment):
 *   HARNESS_TAGS_MODE=add|replace     add (default, the captured behaviour) or replace: assignTags replaces the
 *                                     host's CUSTOM tags (the canary must stop the operation)
 *   HARNESS_TAGS_DELAY_SEC=8          propagation delay: a write shows in reads this many seconds later
 *   HARNESS_TAGS_FAIL_AT=N            the Nth write call (1-based) fails with an RPC exception (mid-batch failure)
 *   HARNESS_TAGS_NEVER=1              writes are accepted but never show (read-back timeout)
 *   HARNESS_TAGS_SESSION=0            no console session (operations wait)
 */
import crypto from 'crypto';
import type { GzTagRecord, ProtectedEntityRecord } from '../src/types/index.js';
import type { InventoryStore } from '../src/inventory/store.js';
import type { TagConsolePort } from '../src/tags/engine.js';
import { TagEngine } from '../src/tags/engine.js';
import { TagOpsStore } from '../src/tags/store.js';
import { readTagsConfig } from '../src/tags/config.js';
import type { AssignTagsPayload, UnassignTagsPayload } from '../src/tags/payload.js';
import type { TagRoutesDeps } from '../src/tags/routes.js';

export const HARNESS_COMPANY = { id: 'c0ffee000000000000000001', name: 'Example Corp' };

export interface FakeTagConsoleOptions {
  mode?: 'add' | 'replace';
  delayMs?: number;
  failAt?: number | null;
  never?: boolean;
  session?: boolean;
  now?: () => number;
}

/** In-memory console: hosts (type, company, flags, gzTagIds) and the tag catalogue. */
export class FakeTagConsole implements TagConsolePort {
  readonly hosts = new Map<string, ProtectedEntityRecord>();
  readonly tags = new Map<string, GzTagRecord>();
  readonly calls: Array<{ method: string; payload: unknown }> = [];
  private writes = 0;
  private pending: Array<{ at: number; apply: () => void }> = [];
  opts: Required<Omit<FakeTagConsoleOptions, 'failAt'>> & { failAt: number | null };

  constructor(opts: FakeTagConsoleOptions = {}) {
    this.opts = { mode: opts.mode ?? 'add', delayMs: opts.delayMs ?? 0, failAt: opts.failAt ?? null, never: opts.never ?? false, session: opts.session ?? true, now: opts.now ?? Date.now };
  }

  static fromEnv(env: NodeJS.ProcessEnv = process.env): FakeTagConsole {
    const fail = Number(env.HARNESS_TAGS_FAIL_AT);
    return new FakeTagConsole({
      mode: env.HARNESS_TAGS_MODE === 'replace' ? 'replace' : 'add',
      delayMs: Number.isFinite(Number(env.HARNESS_TAGS_DELAY_SEC)) && env.HARNESS_TAGS_DELAY_SEC ? Number(env.HARNESS_TAGS_DELAY_SEC) * 1000 : 8000,
      failAt: Number.isInteger(fail) && fail > 0 ? fail : null,
      never: env.HARNESS_TAGS_NEVER === '1',
      session: env.HARNESS_TAGS_SESSION !== '0',
    });
  }

  addHost(r: ProtectedEntityRecord): void {
    this.hosts.set(r._id, JSON.parse(JSON.stringify({ ...r, company: r.company ?? HARNESS_COMPANY })));
  }

  addTag(t: { _id: string; name: string; type: number; description?: string | null }): void {
    this.tags.set(t._id, { _id: t._id, name: t.name, type: t.type, description: t.description ?? '', company: HARNESS_COMPANY, created: '2026-01-01T00:00:00', lastModified: '2026-01-01T00:00:00' });
  }

  tagIdsOf(peId: string): string[] {
    return [...((this.hosts.get(peId)?.specifics?.gzTagIds as string[] | undefined) ?? [])];
  }

  private flush(): void {
    const now = this.opts.now();
    const due = this.pending.filter(p => p.at <= now);
    this.pending = this.pending.filter(p => p.at > now);
    for (const p of due) p.apply();
  }

  private later(apply: () => void): void {
    if (this.opts.never) return;
    this.pending.push({ at: this.opts.now() + this.opts.delayMs, apply });
    this.flush();
  }

  private setIds(peId: string, ids: string[]): void {
    const h = this.hosts.get(peId);
    if (!h) return;
    h.specifics = { ...h.specifics, gzTagIds: [...new Set(ids)], gzTags: [...new Set(ids)].map(id => ({ id, name: String(this.tags.get(id)?.name ?? '') })) };
  }

  private countWrite(method: string, payload: unknown): void {
    this.calls.push({ method, payload: JSON.parse(JSON.stringify(payload)) });
    this.writes++;
    if (this.opts.failAt !== null && this.writes === this.opts.failAt) {
      const e = new Error(`RPC exception in ProtectedEntitiesEPS.${method}: Exceptions\\HarnessFailure - invented failure`) as Error & { exceptionType?: string };
      e.name = 'RPCException';
      e.exceptionType = 'Exceptions\\HarnessFailure';
      throw e;
    }
  }

  hasSession(): boolean {
    return this.opts.session;
  }

  async listTags(page: number, limit: number): Promise<{ data: GzTagRecord[]; total: number }> {
    this.flush();
    const all = [...this.tags.values()];
    return { data: all.slice((page - 1) * limit, page * limit).map(t => ({ ...t })), total: all.length };
  }

  async maxAllowedTags(): Promise<number> {
    return 100;
  }

  async readEntities(filter: Array<{ property: string; value: unknown }>, page: number, limit: number): Promise<{ data: ProtectedEntityRecord[]; total: number }> {
    this.flush();
    let rows = [...this.hosts.values()];
    for (const f of filter) {
      if (f.property === 'name') rows = rows.filter(r => r.name.toLowerCase().startsWith(String(f.value).toLowerCase()));
      if (f.property === 'gzTags') {
        const ids = (f.value as string[]) ?? [];
        rows = rows.filter(r => ((r.specifics?.gzTagIds as string[] | undefined) ?? []).some(t => ids.includes(t)));
      }
    }
    return { data: rows.slice((page - 1) * limit, page * limit).map(r => JSON.parse(JSON.stringify(r))), total: rows.length };
  }

  async assignTags(p: AssignTagsPayload): Promise<void> {
    this.countWrite('assignTags', p);
    const created: string[] = [];
    for (const n of p.newTags) {
      const id = crypto.randomBytes(12).toString('hex');
      this.addTag({ _id: id, name: n.name, type: 0 });
      created.push(id);
    }
    const ids = [...p.tags.map(t => t._id), ...created];
    const records = p.records.map(r => r._id);
    this.later(() => {
      for (const peId of records) {
        const cur = this.tagIdsOf(peId);
        if (this.opts.mode === 'replace') {
          const auto = cur.filter(id => this.tags.get(id)?.type === 1);
          this.setIds(peId, [...auto, ...ids]);
        } else this.setIds(peId, [...cur, ...ids]);
      }
    });
  }

  async unassignTags(p: UnassignTagsPayload): Promise<void> {
    this.countWrite('unassignTags', p);
    const ids = new Set(p.tags.map(t => t._id));
    const records = p.records.map(r => r._id);
    this.later(() => { for (const peId of records) this.setIds(peId, this.tagIdsOf(peId).filter(id => !ids.has(id))); });
  }

  async checkTagNameUnique(name: string, tagId: string | null): Promise<boolean> {
    return ![...this.tags.values()].some(t => t._id !== tagId && String(t.name).toLowerCase() === name.toLowerCase());
  }

  async getTagById(id: string): Promise<GzTagRecord | null> {
    const t = this.tags.get(id);
    return t ? { ...t } : null;
  }

  async updateTag(t: { _id: string; name: string; description: string | null }): Promise<void> {
    this.calls.push({ method: 'updateRecords', payload: t });
    const cur = this.tags.get(t._id);
    if (cur) this.tags.set(t._id, { ...cur, name: t.name, description: t.description ?? '' });
  }

  async removeTag(id: string): Promise<void> {
    this.calls.push({ method: 'removeRecords', payload: { records: [{ _id: id }] } });
    this.tags.delete(id);
  }
}

/**
 * The harness wiring: a fake console seeded from the harness index, an in-memory tags.db, the engine (kicked every
 * 2 s, as the inventory scheduler does every 15 s in the server) and the routes' deps for registerDashboard.
 */
export async function createHarnessTags(inv: InventoryStore): Promise<{ deps: Omit<TagRoutesDeps, 'audit'>; console: FakeTagConsole; stop: () => Promise<void> }> {
  const fake = FakeTagConsole.fromEnv();
  for (const id of await inv.searchIds({ limit: 0, offset: 0 }, 100_000)) {
    const full = await inv.getFull(id);
    if (full?.raw) fake.addHost(full.raw as unknown as ProtectedEntityRecord);
  }
  for (const t of await inv.tagCatalogue()) fake.addTag({ _id: t.id, name: t.name, type: t.type ?? 0, description: t.description });
  const config = { ...readTagsConfig({ ...process.env, TAGS_DB_PATH: process.env.TAGS_DB_PATH || ':memory:' }) };
  const store = new TagOpsStore(config.dbPath);
  await store.ready;
  const engine = new TagEngine(store, fake, inv, { config });
  const timer = setInterval(() => engine.kick(), 2000);
  timer.unref?.();
  console.log(`[harness] tag editor fake console: mode=${fake.opts.mode} delay=${fake.opts.delayMs / 1000}s failAt=${fake.opts.failAt ?? '-'} never=${fake.opts.never} session=${fake.opts.session}`);
  return {
    deps: { store, engine, index: inv, console: fake, config },
    console: fake,
    stop: async () => { clearInterval(timer); await engine.stop(); await store.close(); },
  };
}
