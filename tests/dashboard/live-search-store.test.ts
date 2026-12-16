/** The Live Search run records in the audit table: ownership (get_live_query_results) and the persisted run count. */
import { DashboardStore } from '../../src/dashboard/store.js';

const SV = 'bbbbbbbbbbbbbbbbbbbbbb01';

describe('DashboardStore Live Search runs', () => {
  let store: DashboardStore;
  beforeEach(async () => { store = new DashboardStore(':memory:'); await store.ready; });
  afterEach(async () => { await store.close(); });

  test('owner = the actor and uid of the run\'s sent event; unknown / requested-only / malformed ids = null', async () => {
    await store.addEvent('mcp:live:1', 'mcp_live_search', 'alice', { phase: 'requested', uid: 'u-123', sql: 'select 1' });
    await store.addEvent('mcp:live:1', 'mcp_live_search', 'alice', { phase: 'sent', uid: 'u-123', smartViewId: SV });
    expect(await store.liveSearchRunOwner(SV)).toEqual({ username: 'alice', uid: 'u-123' });
    expect(await store.liveSearchRunOwner(SV.toUpperCase())).toEqual({ username: 'alice', uid: 'u-123' });
    expect(await store.liveSearchRunOwner('bbbbbbbbbbbbbbbbbbbbbb02')).toBeNull();
    expect(await store.liveSearchRunOwner('%')).toBeNull();
    // A tool-call event that mentions the id is no ownership record
    await store.addEvent('mcp:x', 'mcp_tool_call', 'bob', { smartViewId: 'bbbbbbbbbbbbbbbbbbbbbb03', phase: 'sent' });
    expect(await store.liveSearchRunOwner('bbbbbbbbbbbbbbbbbbbbbb03')).toBeNull();
  });

  test('runs since a time: requested events only', async () => {
    const before = new Date(Date.now() - 1000).toISOString();
    await store.addEvent('mcp:live:1', 'mcp_live_search', 'alice', { phase: 'requested', uid: 'u-123' });
    await store.addEvent('mcp:live:1', 'mcp_live_search', 'alice', { phase: 'sent', uid: 'u-123', smartViewId: SV });
    await store.addEvent('mcp:live:2', 'mcp_live_search', 'bob', { phase: 'requested', uid: 'u-456' });
    expect(await store.liveSearchRunsSince(before)).toEqual([{ username: 'alice', uid: 'u-123' }, { username: 'bob', uid: 'u-456' }]);
    expect(await store.liveSearchRunsSince(new Date(Date.now() + 60_000).toISOString())).toEqual([]);
  });
});
