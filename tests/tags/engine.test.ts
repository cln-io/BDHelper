/**
 * Bulk tag editor job engine against the harness's fake console (fake clock): fresh re-read before every write,
 * skip-already-done, canary, read-back stop (replace mode, timeout), mid-batch failure, cancel, restart resume,
 * inline new tags + the cap, revert, waiting without a session, the local index updated after verification.
 */
import { AUTO, CUSTOM, host, hostId, kit, startOp, tagId } from './helpers.js';
import { previewRevert } from '../../src/tags/preview.js';
// Static: a dynamic import inside a test compiles routes.ts and its graph within that test's 5 s timeout (about 2 s
// on a cold transform cache even alone, more in a busy full run): that was the occasional timeout of the warning test.
import { operationSummary } from '../../src/tags/routes.js';

const quiet = () => {
  jest.spyOn(console, 'error').mockImplementation(() => undefined);
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
};
afterEach(() => jest.restoreAllMocks());

describe('tag engine', () => {
  it('adds a tag: canary first (1 host), then batches; every write read fresh; all verified; local index updated', async () => {
    const hosts = Array.from({ length: 7 }, (_, i) => host(i + 1, [AUTO[0]]));
    const k = await kit(hosts);
    try {
      const id = await startOp(k, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[0]] });
      await k.drain();
      const op = (await k.ops.getOperation(id))!;
      expect(op.state).toBe('done');
      expect(op.counts).toMatchObject({ hosts: 7, ok: 7, pending: 0, mismatch: 0, failed: 0 });
      const writes = k.fake.calls.filter(c => c.method === 'assignTags');
      // canary (1) + 3 + 3
      expect(writes.map(w => (w.payload as { records: unknown[] }).records.length)).toEqual([1, 3, 3]);
      // automatic tags never in a write
      for (const w of writes) for (const t of (w.payload as { tags: Array<{ _id: string; type: number }> }).tags) { expect(t.type).toBe(0); expect(AUTO).not.toContain(t._id); }
      for (const h of hosts) expect(k.fake.tagIdsOf(h._id).sort()).toEqual([AUTO[0], CUSTOM[0]].sort());
      const local = await k.inv.tagsForHosts(hosts.map(h => h._id));
      expect(local.get(hosts[6]._id)!.map(t => t.id).sort()).toEqual([AUTO[0], CUSTOM[0]].sort());
      expect(k.audit.mock.calls.map(c => c[1])).toEqual(expect.arrayContaining(['tags_operation_state']));
      expect(k.logs.some(l => /\[tags\] operation .* running -> done/.test(l))).toBe(true);
      expect(k.logs.join('\n')).not.toMatch(/HOST-0001|Custom 1/);
    } finally { await k.close(); }
  });

  it('writes from the fresh console read, never from the local index: skips hosts already in the target state', async () => {
    // index: host 1 lacks the tag, host 2 has it. Console: host 1 already has it, host 2 does not.
    const idx = [host(1, []), host(2, [CUSTOM[0]]), host(3, [])];
    const con = [host(1, [CUSTOM[0]]), host(2, []), host(3, [CUSTOM[0]])];
    const k = await kit(idx, { consoleHosts: con });
    try {
      const id = await startOp(k, { hosts: { ids: idx.map(h => h._id) }, add: [CUSTOM[0]] });
      await k.drain();
      const rows = await k.ops.allHosts(id);
      expect(rows.find(r => r.protectedEntityId === hostId(1))!.result).toBe('skipped:already_in_target_state');
      expect(rows.find(r => r.protectedEntityId === hostId(3))!.result).toBe('skipped:already_in_target_state');
      expect(rows.find(r => r.protectedEntityId === hostId(2))!.result).toBe('ok');
      const writes = k.fake.calls.filter(c => c.method === 'assignTags');
      expect(writes).toHaveLength(1);
      expect((writes[0].payload as { records: Array<{ _id: string }> }).records.map(r => r._id)).toEqual([hostId(2)]);
      // the skipped host's local tags follow the console
      expect((await k.inv.tagsForHosts([hostId(1)])).get(hostId(1))!.map(t => t.id)).toEqual([CUSTOM[0]]);
    } finally { await k.close(); }
  });

  it('remove: only hosts carrying the tag are written; a tag no longer custom on the console stops before writing', async () => {
    const hosts = [host(1, [CUSTOM[1], AUTO[0]]), host(2, [AUTO[0]])];
    const k = await kit(hosts);
    try {
      const id = await startOp(k, { hosts: { ids: hosts.map(h => h._id) }, remove: [CUSTOM[1]] });
      await k.drain();
      expect((await k.ops.getOperation(id))!.state).toBe('done');
      expect(k.fake.tagIdsOf(hostId(1))).toEqual([AUTO[0]]);
      expect(k.fake.calls.filter(c => c.method === 'unassignTags')).toHaveLength(1);
      // now the console turns CUSTOM[2] into an automatic tag: the next operation stops, nothing written
      const id2 = await startOp(k, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[2]] });
      k.fake.tags.get(CUSTOM[2])!.type = 1;
      const before = k.fake.calls.length;
      await k.drain();
      const op2 = (await k.ops.getOperation(id2))!;
      expect(op2).toMatchObject({ state: 'stopped', stopReason: 'tag_changed' });
      expect(k.fake.calls.length).toBe(before);
    } finally { await k.close(); }
  });

  it('replace mode: the canary read-back mismatches and the operation stops with nothing else written', async () => {
    quiet();
    const hosts = Array.from({ length: 5 }, (_, i) => host(i + 1, [CUSTOM[0], AUTO[0]]));
    const k = await kit(hosts, { console: { mode: 'replace' } });
    try {
      const id = await startOp(k, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[1]] });
      await k.drain();
      const op = (await k.ops.getOperation(id))!;
      expect(op).toMatchObject({ state: 'stopped', stopReason: 'canary_mismatch' });
      expect(op.stopDetail).toMatchObject({ protectedEntityId: hostId(1), observed: expect.arrayContaining([AUTO[0], CUSTOM[1]]) });
      expect((op.stopDetail!.observed as string[])).not.toContain(CUSTOM[0]);
      expect(k.fake.calls.filter(c => c.method === 'assignTags')).toHaveLength(1);
      expect(op.counts).toMatchObject({ mismatch: 1, pending: 4, ok: 0 });
      // a stopped operation never writes again
      await k.engine.runOnce();
      expect(k.fake.calls).toHaveLength(1);
    } finally { await k.close(); }
  });

  it('propagation delay within the timeout passes; a write that never shows stops at the timeout', async () => {
    quiet();
    const hosts = [host(1), host(2)];
    const slow = await kit(hosts, { console: { delayMs: 12_000 } });
    try {
      const id = await startOp(slow, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[0]] });
      await slow.drain();
      expect((await slow.ops.getOperation(id))!.state).toBe('done');
    } finally { await slow.close(); }
    const k = await kit(hosts, { console: { never: true } });
    try {
      const id = await startOp(k, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[0]] });
      await k.drain();
      const op = (await k.ops.getOperation(id))!;
      expect(op).toMatchObject({ state: 'stopped', stopReason: 'canary_timeout' });
      expect(k.fake.calls).toHaveLength(1);
    } finally { await k.close(); }
  });

  it('mid-batch failure: the failing call ends the operation, nothing later is sent, no automatic retry', async () => {
    quiet();
    // batch 2 has two distinct deltas (two calls): fail the 2nd write overall (= first call of batch 2)
    const hosts = [host(1), host(2), host(3, [CUSTOM[0]]), host(4)];
    const k = await kit(hosts, { console: { failAt: 2 } });
    try {
      const id = await startOp(k, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[0], CUSTOM[1]] });
      await k.drain();
      const op = (await k.ops.getOperation(id))!;
      expect(op).toMatchObject({ state: 'failed', stopReason: 'console_write_failed' });
      expect(k.fake.calls).toHaveLength(2);
      const rows = await k.ops.allHosts(id);
      expect(rows.filter(r => r.result === 'failed').length).toBeGreaterThan(0);
      expect(rows.find(r => r.result === 'failed')!.errorClass).toBe('Exceptions\\HarnessFailure');
      await k.engine.runOnce();
      expect(k.fake.calls).toHaveLength(2);
    } finally { await k.close(); }
  });

  it('cancel takes effect between batches; a queued operation cancels at once', async () => {
    const hosts = Array.from({ length: 7 }, (_, i) => host(i + 1));
    const k = await kit(hosts);
    try {
      const id = await startOp(k, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[0]] });
      // cancel arrives while the canary is being verified
      const origSleep = (k.engine as unknown as { sleep: (ms: number) => Promise<void> }).sleep;
      let cancelled = false;
      (k.engine as unknown as { sleep: (ms: number) => Promise<void> }).sleep = async ms => {
        if (!cancelled) { cancelled = true; await k.ops.updateOperation(id, { cancelRequested: true }, new Date(k.clock.t).toISOString()); }
        return origSleep(ms);
      };
      await k.drain();
      const op = (await k.ops.getOperation(id))!;
      expect(op.state).toBe('cancelled');
      expect(op.counts.ok).toBe(1);
      expect(k.fake.calls).toHaveLength(1);
    } finally { await k.close(); }
  });

  it('restart: a batch written before a crash is verified, never written again; a write that never landed stops it', async () => {
    quiet();
    const hosts = [host(1), host(2)];
    const k = await kit(hosts);
    try {
      const id = await startOp(k, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[0]] });
      // simulate: the engine stored the canary's write intent and the console applied it, then the process died
      const at = new Date(k.clock.t).toISOString();
      await k.ops.updateOperation(id, { state: 'running', startedAt: at }, at);
      await k.ops.updateHosts(id, [{ protectedEntityId: hostId(1), patch: { beforeIds: [], expectedIds: [CUSTOM[0]], batch: 0, writtenAt: at } }], at);
      k.fake.hosts.get(hostId(1))!.specifics.gzTagIds = [CUSTOM[0]];
      await k.drain();
      expect((await k.ops.getOperation(id))!.state).toBe('done');
      // only host 2 was written by the engine
      expect(k.fake.calls.map(c => (c.payload as { records: Array<{ _id: string }> }).records.map(r => r._id))).toEqual([[hostId(2)]]);
    } finally { await k.close(); }
    const k2 = await kit(hosts);
    try {
      const id = await startOp(k2, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[0]] });
      const at = new Date(k2.clock.t).toISOString();
      await k2.ops.updateOperation(id, { state: 'verifying', startedAt: at }, at);
      await k2.ops.updateHosts(id, [{ protectedEntityId: hostId(1), patch: { beforeIds: [], expectedIds: [CUSTOM[0]], batch: 0, writtenAt: at } }], at);
      await k2.drain();
      expect((await k2.ops.getOperation(id))!).toMatchObject({ state: 'stopped', stopReason: 'restart_unverified' });
      expect(k2.fake.calls).toHaveLength(0);
    } finally { await k2.close(); }
  });

  it('inline new tags: created by the first assignTags (newTags), resolved by name, then used by id; cap and names checked first', async () => {
    const hosts = Array.from({ length: 4 }, (_, i) => host(i + 1));
    const k = await kit(hosts);
    try {
      const id = await startOp(k, { hosts: { ids: hosts.map(h => h._id) }, addNew: [{ name: 'Fresh Tag', description: 'invented' }] });
      await k.drain();
      const op = (await k.ops.getOperation(id))!;
      expect(op.state).toBe('done');
      const created = op.parameters.addNew[0].id!;
      expect(created).toMatch(/^[0-9a-f]{24}$/);
      const writes = k.fake.calls.filter(c => c.method === 'assignTags').map(c => c.payload as { newTags: Array<{ name: string }>; tags: Array<{ _id: string }> });
      expect(writes[0].newTags).toEqual([{ _id: '', name: 'Fresh Tag', type: 0, company: '', companyId: expect.any(String) }]);
      expect(writes.slice(1).every(w => w.newTags.length === 0 && w.tags[0]._id === created)).toBe(true);
      expect(k.fake.tags.get(created)!.description).toBe('invented');
      for (const h of hosts) expect(k.fake.tagIdsOf(h._id)).toEqual([created]);
      expect((await k.inv.getTag(created))?.name).toBe('Fresh Tag');
    } finally { await k.close(); }
  });

  it('a created tag whose description cannot be set: the operation finishes, with a warning on it', async () => {
    quiet();
    const k = await kit([host(1), host(2)]);
    try {
      // What the operation had stored when the description call went out (the order is pinned below)
      let atCall: { addNewId: string | undefined; placeholders: number; warnings: number } | null = null;
      let opId = '';
      jest.spyOn(k.fake, 'updateTag').mockImplementation(async () => {
        const cur = (await k.ops.getOperation(opId))!;
        const rows = await k.ops.allHosts(opId);
        atCall = {
          addNewId: cur.parameters.addNew[0].id,
          placeholders: rows.filter(r => [...r.adds, ...(r.expectedIds ?? [])].some(x => x.startsWith('new:'))).length,
          warnings: (cur.parameters.warnings ?? []).length,
        };
        throw new Error('HTTP 500 from console');
      });
      const id = opId = await startOp(k, { hosts: { ids: [hostId(1), hostId(2)] }, addNew: [{ name: 'Described', description: 'will fail' }] });
      await k.drain();
      const op = (await k.ops.getOperation(id))!;
      expect(op.state).toBe('done');
      const created = op.parameters.addNew[0].id!;
      expect(created).toMatch(/^[0-9a-f]{24}$/);
      // The created tag's id was stored (operation and host rows) before the description was sent to the console
      expect(atCall).toEqual({ addNewId: created, placeholders: 0, warnings: 0 });
      expect(k.fake.updateTag).toHaveBeenCalledTimes(1);
      expect(op.parameters.warnings).toEqual([{ code: 'new_tag_description_not_set', tagId: created, name: 'Described', message: expect.stringMatching(/^Tag created, description not set/), at: expect.any(String) }]);
      expect(operationSummary(op, new Map()).warnings).toHaveLength(1);
      expect(k.fake.calls.filter(c => c.method === 'assignTags')).toHaveLength(2);
    } finally { await k.close(); }
  });

  it('new tags: the cap and a name taken on the console end the operation before anything is written', async () => {
    quiet();
    const hosts = [host(1)];
    const k = await kit(hosts);
    try {
      const id = await startOp(k, { hosts: { ids: [hostId(1)] }, addNew: [{ name: 'Later Taken' }] });
      k.fake.addTag({ _id: tagId(99), name: 'later taken', type: 1 });
      await k.drain();
      expect((await k.ops.getOperation(id))!).toMatchObject({ state: 'failed', stopReason: 'tag_name_taken' });
      jest.spyOn(k.fake, 'maxAllowedTags').mockResolvedValue(k.fake.tags.size);
      const id2 = await startOp(k, { hosts: { ids: [hostId(1)] }, addNew: [{ name: 'One More' }] });
      await k.drain();
      expect((await k.ops.getOperation(id2))!).toMatchObject({ state: 'failed', stopReason: 'tag_limit_reached' });
      expect(k.fake.calls).toHaveLength(0);
    } finally { await k.close(); }
  });

  it('revert: inverse per host from the stored before-state, compared with the current console state', async () => {
    const hosts = [host(1, [CUSTOM[0]]), host(2, [])];
    const k = await kit(hosts);
    try {
      const id = await startOp(k, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[1]], remove: [CUSTOM[0]] });
      await k.drain();
      expect(k.fake.tagIdsOf(hostId(1))).toEqual([CUSTOM[1]]);
      // someone already removed CUSTOM[1] from host 2 on the console
      k.fake.hosts.get(hostId(2))!.specifics.gzTagIds = [];
      const src = (await k.ops.getOperation(id))!;
      const comp = await previewRevert(k.inv, k.cfg, src, await k.ops.allHosts(id));
      expect(comp.result.kind).toBe('revert');
      const at = new Date(k.clock.t).toISOString();
      const rev = await k.ops.createPreview({ id: 'r'.repeat(8) + '-0000-0000-0000-000000000000', kind: 'revert', requestedBy: 'alice', createdAt: at, expiresAt: new Date(k.clock.t + 600_000).toISOString(), parameters: comp.parameters, batchSize: 3, revertOf: id }, comp.hosts);
      await k.ops.startPreview(rev.id, at);
      await k.drain();
      expect((await k.ops.getOperation(rev.id))!.state).toBe('done');
      expect(k.fake.tagIdsOf(hostId(1)).sort()).toEqual([CUSTOM[0]]);
      expect(k.fake.tagIdsOf(hostId(2))).toEqual([]);
      const rows = await k.ops.allHosts(rev.id);
      expect(rows.find(r => r.protectedEntityId === hostId(2))!.result).toBe('skipped:already_in_target_state');
    } finally { await k.close(); }
  });

  it('waits without a console session (never logs in) and while the kill switch is off', async () => {
    const hosts = [host(1)];
    const k = await kit(hosts, { console: { session: false } });
    try {
      const id = await startOp(k, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[0]] });
      await k.engine.runOnce();
      expect((await k.ops.getOperation(id))!.state).toBe('queued');
      expect(k.engine.waitingForSession).toBe(true);
      expect(k.fake.calls).toHaveLength(0);
      k.fake.opts.session = true;
      (k.engine.config as { writeEnabled: boolean }).writeEnabled = false;
      await k.engine.runOnce();
      expect((await k.ops.getOperation(id))!.state).toBe('queued');
      (k.engine.config as { writeEnabled: boolean }).writeEnabled = true;
      await k.drain();
      expect((await k.ops.getOperation(id))!.state).toBe('done');
    } finally { await k.close(); }
  });

  it('skips hosts the fresh read shows as unmanaged, appliances, another type or company, or gone', async () => {
    const idx = [host(1), host(2), host(3), host(4), host(5), host(6)];
    const con = [host(1), host(2, [], { specifics: { isManaged: false } }), host(3, [], { specifics: { isSva: true } }), host(4, [], { type: 259 }), host(5, [], { company: { id: 'f'.repeat(24), name: 'Other' } })];
    const k = await kit(idx, { consoleHosts: con });
    try {
      const id = await startOp(k, { hosts: { ids: idx.map(h => h._id) }, add: [CUSTOM[0]] });
      await k.drain();
      const res = Object.fromEntries((await k.ops.allHosts(id)).map(r => [r.protectedEntityId, r.result]));
      expect(res).toEqual({
        [hostId(1)]: 'ok', [hostId(2)]: 'skipped:unmanaged', [hostId(3)]: 'skipped:appliance', [hostId(4)]: 'skipped:wrong_type',
        [hostId(5)]: 'skipped:other_company', [hostId(6)]: 'skipped:not_found_on_console',
      });
      expect(k.fake.calls).toHaveLength(1);
    } finally { await k.close(); }
  });

  it('a fresh row without isManaged true is never written; a lost engine claim stops the pass before any write', async () => {
    quiet();
    const k = await kit([host(1), host(2)], { consoleHosts: [host(1, [], { specifics: { isManaged: undefined } }), host(2)] });
    try {
      const id = await startOp(k, { hosts: { ids: [hostId(1), hostId(2)] }, add: [CUSTOM[0]] });
      // another process holds a fresh claim: this engine does nothing
      await k.ops.claimEngine('other', new Date(k.clock.t).toISOString(), new Date(k.clock.t - 1).toISOString());
      await k.engine.runOnce();
      expect(k.fake.calls).toHaveLength(0);
      expect((await k.ops.getOperation(id))!.state).toBe('queued');
      await k.ops.releaseEngine('other');
      // the claim is taken over between the fresh read and the write: nothing sent
      const orig = k.fake.readEntities.bind(k.fake);
      let stolen = false;
      jest.spyOn(k.fake, 'readEntities').mockImplementation(async (...a) => {
        const r = await orig(...a);
        if (!stolen) { stolen = true; await k.ops.releaseEngine(k.engine.owner); await k.ops.claimEngine('other', new Date(k.clock.t).toISOString(), new Date(k.clock.t - 1).toISOString()); }
        return r;
      });
      await k.engine.runOnce();
      expect(k.fake.calls).toHaveLength(0);
      await k.ops.releaseEngine('other');
      jest.restoreAllMocks();
      quiet();
      await k.drain();
      const res = Object.fromEntries((await k.ops.allHosts(id)).map(r => [r.protectedEntityId, r.result]));
      expect(res).toEqual({ [hostId(1)]: 'skipped:unmanaged', [hostId(2)]: 'ok' });
    } finally { await k.close(); }
  });

  it('console read errors before a write back off (nothing written) and fail after 10 in a row', async () => {
    quiet();
    const k = await kit([host(1)]);
    try {
      const id = await startOp(k, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[0]] });
      jest.spyOn(k.fake, 'readEntities').mockRejectedValue(new Error('HTTP 502 from console'));
      await k.engine.runOnce();
      let op = (await k.ops.getOperation(id))!;
      expect(op.state).toBe('running');
      expect(op.consecutiveErrors).toBe(1);
      expect(Date.parse(op.nextTryAt!)).toBeGreaterThan(k.clock.t);
      await k.engine.runOnce();
      expect((await k.ops.getOperation(id))!.consecutiveErrors).toBe(1); // not due yet
      for (let i = 0; i < 12; i++) { k.clock.t += 11 * 60_000; await k.engine.runOnce(); }
      op = (await k.ops.getOperation(id))!;
      expect(op).toMatchObject({ state: 'failed', stopReason: 'console_read_failed' });
      expect(k.fake.calls).toHaveLength(0);
    } finally { await k.close(); }
  });
});
