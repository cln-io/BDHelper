/** The verification report's tag-writes check: counts only, warn after a stopped / failed operation, off with the kill switch. */
import { buildVerifyReport } from '../../src/dashboard/verify.js';

async function check(tagWrites: () => Promise<unknown>) {
  const r = await buildVerifyReport({ env: { NODE_ENV: 'test' }, tagWrites, features: { tagWrites: true } });
  return r.checks.find(c => c.id === 'tag-writes')!;
}

describe('verify: tag writes', () => {
  beforeEach(() => jest.spyOn(console, 'error').mockImplementation(() => undefined));
  afterEach(() => jest.restoreAllMocks());

  it('ok / warn / off, counts only', async () => {
    const last = { id: 'x', state: 'done', kind: 'add', finishedAt: '2026-11-19T10:00:00.000Z', counts: { hosts: 3, ok: 3, skipped: 0, mismatch: 0, failed: 0, pending: 0 } };
    const ok = await check(async () => ({ writeEnabled: true, byState: { done: 2, 'preview-expired': 4 }, last, active: null }));
    expect(ok.status).toBe('ok');
    expect(ok.summary).toBe('tag writes enabled, 2 operation(s), last done');
    expect(ok.facts).toMatchObject({ writeEnabled: true, lastOk: 3, operationsByState: { done: 2 } });
    expect(JSON.stringify(ok.facts)).not.toMatch(/requestedBy|"x"/);
    const warn = await check(async () => ({ writeEnabled: true, byState: { stopped: 1 }, last: { ...last, state: 'stopped' }, active: null }));
    expect(warn.status).toBe('warn');
    expect((await check(async () => ({ writeEnabled: false, byState: {}, last: null, active: null }))).status).toBe('off');
    expect((await check(async () => { throw new Error('tags.db closed'); })).status).toBe('fail');
  });
});
