/** Bulk tag editor test kit: invented hosts / tags, an index + fake console in step, a fake clock, operation helpers. */
import crypto from 'crypto';
import { InventoryStore } from '../../src/inventory/store.js';
import type { ProtectedEntityRecord } from '../../src/types/index.js';
import { TagOpsStore } from '../../src/tags/store.js';
import { TagEngine, type TagAudit } from '../../src/tags/engine.js';
import { readTagsConfig, type TagsConfig } from '../../src/tags/config.js';
import { parsePreviewBody, previewFromInput } from '../../src/tags/preview.js';
import { FakeTagConsole, HARNESS_COMPANY } from '../../scripts/harness-tags-console.js';

export const COMPANY = HARNESS_COMPANY;
export const tagId = (n: number): string => `7a${String(n).padStart(22, '0')}`;
export const hostId = (n: number): string => `a${String(n).padStart(23, '0')}`;
/** Custom tags 1..5, automatic tags 11..12. */
export const CUSTOM = [1, 2, 3, 4, 5].map(tagId);
export const AUTO = [11, 12].map(tagId);

export function host(n: number, tags: string[] = [], over: Partial<ProtectedEntityRecord> & { specifics?: Record<string, unknown> } = {}): ProtectedEntityRecord {
  const { specifics, ...rest } = over;
  return {
    _id: hostId(n), name: `HOST-${String(n).padStart(4, '0')}`, type: 260, company: { ...COMPANY },
    specifics: { endpointId: `e${hostId(n).slice(1)}`, isManaged: true, isSva: false, gzTagIds: [...tags], ...(specifics ?? {}) },
    ...rest,
  } as ProtectedEntityRecord;
}

export interface Kit {
  inv: InventoryStore;
  ops: TagOpsStore;
  fake: FakeTagConsole;
  engine: TagEngine;
  cfg: TagsConfig;
  clock: { t: number };
  audit: jest.Mock;
  logs: string[];
  /** Run engine passes until no operation is active (or `max` passes). */
  drain(max?: number): Promise<void>;
  close(): Promise<void>;
}

export async function kit(hosts: ProtectedEntityRecord[], opts: { cfg?: Partial<TagsConfig>; console?: Partial<FakeTagConsole['opts']>; consoleHosts?: ProtectedEntityRecord[] } = {}): Promise<Kit> {
  const clock = { t: Date.parse('2026-11-19T10:00:00Z') };
  const now = () => clock.t;
  const inv = new InventoryStore(':memory:', { presence: { enabled: false } });
  await inv.ready;
  await inv.upsertRecords(hosts, new Date(now()).toISOString());
  const tags = [...CUSTOM.map((id, i) => ({ id, name: `Custom ${i + 1}`, type: 0 })), ...AUTO.map((id, i) => ({ id, name: `Auto ${i + 1}`, type: 1 }))];
  await inv.saveTagCatalogue(tags.map(t => ({ ...t, description: null, created: null, lastModified: null })), new Date(now()).toISOString(), true);
  const fake = new FakeTagConsole({ now, delayMs: 0, ...(opts.console ?? {}) });
  for (const h of opts.consoleHosts ?? hosts) fake.addHost(h);
  for (const t of tags) fake.addTag({ _id: t.id, name: t.name, type: t.type });
  const ops = new TagOpsStore(':memory:');
  await ops.ready;
  const cfg: TagsConfig = { ...readTagsConfig({ NODE_ENV: 'test' }), verifyPollSec: 5, verifyTimeoutSec: 30, batchSize: 3, ...(opts.cfg ?? {}) };
  const audit = jest.fn(async () => undefined) as jest.Mock & TagAudit;
  const logs: string[] = [];
  const engine = new TagEngine(ops, fake, inv, { config: cfg, audit, now, sleep: async ms => { clock.t += ms; }, log: l => logs.push(l) });
  return {
    inv, ops, fake, engine, cfg, clock, audit, logs,
    async drain(max = 20) {
      for (let i = 0; i < max; i++) {
        if (!(await ops.activeOperation())) return;
        await engine.runOnce();
        clock.t += 60_000;
      }
    },
    async close() { await engine.stop(); await ops.close(); await inv.close(); },
  };
}

/** Preview + start (what the two POST routes do), as user `who`. */
export async function startOp(k: Kit, body: Record<string, unknown>, who = 'alice'): Promise<string> {
  const comp = await previewFromInput(k.inv, k.cfg, parsePreviewBody(body, k.cfg));
  const at = new Date(k.clock.t).toISOString();
  const op = await k.ops.createPreview({
    id: crypto.randomUUID(), kind: comp.result.kind, requestedBy: who, createdAt: at, expiresAt: new Date(k.clock.t + 600_000).toISOString(),
    parameters: comp.parameters, batchSize: k.cfg.batchSize,
  }, comp.hosts);
  const s = await k.ops.startPreview(op.id, at);
  if (!s.ok) throw new Error(`start failed: ${s.reason}`);
  return op.id;
}
