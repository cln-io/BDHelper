/** Fingerprints, grouping, bounds, retention, reopen, persistence of the error log. */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fingerprintOf, normalizeClientMessage, normalizeMessage, normalizePath } from '../../src/errorlog/fingerprint';
import { ErrorLogStore } from '../../src/errorlog/store';
import { readErrorLogConfig } from '../../src/errorlog/config';
import { makeLog } from './helpers';

describe('normalizeMessage', () => {
  it.each([
    ['connect ECONNREFUSED 10.20.0.5:443', 'connect ECONNREFUSED <ip>'],
    ['Job 6f1c2a9e-1111-4c1e-9d7a-1b2c3d4e5f60 failed', 'Job <uuid> failed'],
    ['took 1234 ms at 2026-11-16T10:00:00.123Z', 'took <n> at <ts>'],
    ['sha 0123456789abcdef0123 mismatch', 'sha <hash> mismatch'],
    ['Path does not exist: C:\\Users\\bob\\file.exe', 'Path does not exist: <path>'],
    ['open /app/data/queue.db failed', 'open <path> failed'],
    ['host srv-dc01.corp.example.com unreachable', 'host <host> unreachable'],
    ['mail to alice@example.org refused', 'mail to <email> refused'],
    ['GET https://console.example/api?x=1 failed', 'GET <url> failed'],
    ['token <redacted:len=32> rejected', 'token <redacted> rejected'],
    ['path <path 12 chars, sha256:0123456789ab> missing', 'path <path> missing'],
  ])('%s', (input, out) => {
    expect(normalizeMessage(input)).toBe(out);
  });

  it('keeps file names and code words, caps the pattern', () => {
    expect(normalizeMessage("Cannot read properties of null (reading 'textContent') in app.js")).toBe("Cannot read properties of null (reading 'textContent') in app.js");
    expect(normalizeMessage('x'.repeat(5000)).length).toBeLessThanOrEqual(303);
  });

  it('client messages: quoted strings and words with digits collapse', () => {
    expect(normalizeClientMessage("Cannot read 'abc' of el42 at x1y2")).toBe('Cannot read <str> of <n> at <n>');
    expect(normalizeClientMessage('GET /dashboard/api/requests/9?x=1 failed: HTTP 500')).toBe(normalizeClientMessage('GET /dashboard/api/requests/12 failed: HTTP 502'));
  });

  it('host names with numbers group together', () => {
    expect(normalizeMessage('DESKTOP-001 offline')).toBe(normalizeMessage('DESKTOP-042 offline'));
  });

  it('normalizePath replaces id-like segments; fingerprint separates source, route and status', () => {
    expect(normalizePath('/dashboard/api/requests/6f1c2a9e-1111/download?x=1')).toBe('/dashboard/api/requests/:id/download');
    expect(normalizePath('/api/devices/WEB01/x')).toBe('/api/devices/:id/x');
    const base = { source: 'http', route: '/a', status: 500, pattern: 'boom' };
    expect(fingerprintOf(base)).toMatch(/^[0-9a-f]{24}$/);
    expect(fingerprintOf(base)).toBe(fingerprintOf({ ...base }));
    expect(fingerprintOf(base)).not.toBe(fingerprintOf({ ...base, status: 502 }));
    expect(fingerprintOf(base)).not.toBe(fingerprintOf({ ...base, route: '/b' }));
    expect(fingerprintOf(base)).not.toBe(fingerprintOf({ ...base, source: 'console' }));
  });
});

describe('ErrorLogStore via the recorder', () => {
  it('one row per fingerprint with count, first/last seen, versions and bounded samples', async () => {
    const { store, recorder } = await makeLog({ maxSamples: 3 });
    const t0 = Date.parse('2026-11-01T00:00:00Z');
    for (let i = 0; i < 1000; i++) {
      recorder.record({ source: 'http', severity: 'error', kind: 'POST', route: '/x', status: 502, at: t0 + i * 60_000, message: `connect ECONNREFUSED 10.0.0.${i % 250}:443 after ${i} ms` });
    }
    await recorder.flush();
    const { rows, total } = await store.list();
    expect(total).toBe(1);
    expect(rows[0]).toMatchObject({ count: 1000, firstSeen: new Date(t0).toISOString(), lastSeen: new Date(t0 + 999 * 60_000).toISOString(), firstVersion: '9.9.9+abc1234', lastVersion: '9.9.9+abc1234', state: 'open', sampleCount: 3 });
    // A second flush adds up and still keeps 3 samples (the newest)
    recorder.record({ source: 'http', severity: 'error', kind: 'POST', route: '/x', status: 502, message: 'connect ECONNREFUSED 10.9.9.9:443 after 1 ms' });
    await recorder.flush();
    const g = await store.get(rows[0].id);
    expect(g!.count).toBe(1001);
    expect(g!.samples).toHaveLength(3);
    expect(g!.samples[0].message).toContain('10.9.9.9');
    expect(g!.samples[0]).toMatchObject({ version: '9.9.9+abc1234', commit: 'abc1234def' });
    await store.close();
  });

  it('a resolved group reopens when it occurs again, with the version', async () => {
    const { store, recorder } = await makeLog();
    recorder.record({ source: 'console', severity: 'error', message: 'SQLITE_BUSY: database is locked' });
    await recorder.flush();
    const [g] = (await store.list()).rows;
    expect(await store.setState(g.id, 'resolved', 'alice', '1.0.0+old', 'fixed by retry')).toBe(true);
    let cur = await store.get(g.id);
    expect(cur).toMatchObject({ state: 'resolved', stateBy: 'alice', resolvedVersion: '1.0.0+old', note: 'fixed by retry', reopenCount: 0 });
    recorder.record({ source: 'console', severity: 'error', message: 'SQLITE_BUSY: database is locked' });
    await recorder.flush();
    cur = await store.get(g.id);
    expect(cur).toMatchObject({ state: 'open', reopenCount: 1, reopenedVersion: '9.9.9+abc1234', count: 2, resolvedVersion: '1.0.0+old' });
    expect(cur!.reopenedAt).not.toBeNull();
    // An occurrence from before a resolve, written after it, does not reopen it; version fields follow the timestamps
    await store.setState(g.id, 'resolved', 'alice', 'v2');
    recorder.record({ source: 'console', severity: 'error', message: 'SQLITE_BUSY: database is locked', at: Date.parse('2020-01-01T00:00:00Z') });
    await recorder.flush();
    cur = await store.get(g.id);
    expect(cur).toMatchObject({ state: 'resolved', reopenCount: 1, count: 3, firstSeen: '2020-01-01T00:00:00.000Z' });
    // Acknowledged stays acknowledged on recurrence
    await store.setState(g.id, 'acknowledged', 'alice', 'v');
    recorder.record({ source: 'console', severity: 'error', message: 'SQLITE_BUSY: database is locked' });
    await recorder.flush();
    expect((await store.get(g.id))!.state).toBe('acknowledged');
    await store.close();
  });

  it('caps the number of groups (least recently seen go) and prunes by retention', async () => {
    const { store, recorder } = await makeLog({ maxGroups: 10, retentionDays: 30 });
    const now = Date.now();
    for (let i = 0; i < 15; i++) recorder.record({ source: 'console', severity: 'warn', message: `distinct failure kind ${String.fromCharCode(97 + i)}`, at: now - (15 - i) * 1000 });
    await recorder.flush();
    const { rows, total } = await store.list({ limit: 100 });
    expect(total).toBe(10);
    expect(rows.map(r => r.title)).not.toContain('distinct failure kind a');
    await store.close();
  });

  it('eviction prefers resolved, then acknowledged, then lower severity; one source holds at most half', async () => {
    const { store, recorder } = await makeLog({ maxGroups: 20 });
    const now = Date.now();
    // 10 old unresolved errors from the queue, then a console storm of 30 newer warnings
    for (let i = 0; i < 10; i++) recorder.record({ source: 'job', severity: 'error', message: `job failure ${String.fromCharCode(97 + i)}`, at: now - 100_000 + i });
    await recorder.flush();
    const jobs = (await store.list({ sources: ['job'] })).rows;
    await store.setState(jobs[0].id, 'resolved', 'a', 'v');
    for (let i = 0; i < 30; i++) recorder.record({ source: 'console', severity: 'warn', message: `storm line ${String.fromCharCode(97 + (i % 26))}${String.fromCharCode(97 + Math.floor(i / 26))}`, at: now - 1000 + i });
    await recorder.flush();
    const rows = (await store.list({ limit: 100 })).rows;
    expect(rows).toHaveLength(20);
    expect(rows.filter(r => r.source === 'console')).toHaveLength(10); // sourceGroupCap(20)
    expect(rows.filter(r => r.source === 'job')).toHaveLength(10);
    // Over the global cap: the resolved one goes before any unresolved error, info before error
    recorder.record({ source: 'mail', severity: 'info', message: 'just info', at: now });
    recorder.record({ source: 'login', severity: 'error', message: 'login broke', at: now });
    await recorder.flush();
    const after = (await store.list({ limit: 100 })).rows;
    expect(after.find(r => r.id === jobs[0].id)).toBeUndefined();
    expect(after.find(r => r.title === 'login broke')).toBeDefined();
    expect(after.filter(r => r.source === 'job' && r.state === 'open')).toHaveLength(9);
    await store.close();
  });

  it('prunes groups not seen for ERROR_LOG_RETENTION_DAYS (and their samples)', async () => {
    const { store, recorder } = await makeLog({ retentionDays: 30 });
    const now = Date.now();
    recorder.record({ source: 'console', severity: 'warn', message: 'very old', at: now - 40 * 86_400_000 });
    recorder.record({ source: 'console', severity: 'warn', message: 'recent', at: now - 86_400_000 });
    await recorder.flush();
    expect(await store.prune(now)).toBe(1);
    expect((await store.list()).rows.map(r => r.title)).toEqual(['recent']);
    expect((await store.samplesFor([...(await store.list()).rows.map(r => r.id), 'gone'])).size).toBe(1);
    await store.close();
  });

  it('filters, sorts, summarises and purges', async () => {
    const { store, recorder } = await makeLog();
    recorder.record({ source: 'http', severity: 'info', status: 404, route: '/nope', message: 'Route not found' });
    for (let i = 0; i < 5; i++) recorder.record({ source: 'job', severity: 'warn', kind: 'path_missing', message: 'path missing' });
    recorder.record({ source: 'mail', severity: 'error', message: 'relay down' });
    await recorder.flush();
    expect((await store.list({ severities: ['error', 'warn'] })).total).toBe(2);
    expect((await store.list({ sources: ['job'] })).rows[0].count).toBe(5);
    expect((await store.list({ minCount: 2 })).total).toBe(1);
    expect((await store.list({ q: 'relay' })).total).toBe(1);
    expect((await store.list({ q: '100%_' })).total).toBe(0);
    expect((await store.list({ sort: 'count' })).rows[0].source).toBe('job');
    const s = await store.summary();
    expect(s).toMatchObject({ groups: 3, occurrences: 7, bySource: { http: 1, job: 1, mail: 1 }, bySeverity: { info: 1, warn: 1, error: 1 }, versions: ['9.9.9+abc1234'] });
    const mail = (await store.list({ sources: ['mail'] })).rows[0];
    await store.setState(mail.id, 'resolved', 'a', 'v');
    expect(await store.purge({ states: ['resolved'] })).toBe(1);
    expect((await store.list()).total).toBe(2);
    expect(await store.delete((await store.list()).rows[0].id)).toBe(true);
    expect(await store.purge({})).toBe(1);
    await store.close();
  });

  it('survives a restart (own SQLite file, WAL)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'errlog-'));
    const file = path.join(dir, 'sub', 'errors.db');
    const a = await makeLog({}, file);
    a.recorder.record({ source: 'console', severity: 'error', message: 'kept across restarts' });
    await a.recorder.detach(a.store);
    await a.store.close();
    const b = new ErrorLogStore(file, { maxGroups: 100, maxSamples: 3, retentionDays: 90 });
    const { rows } = await b.list();
    expect(rows.map(r => r.title)).toEqual(['kept across restarts']);
    await b.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('config: defaults, overrides and invalid values', () => {
    expect(readErrorLogConfig({ NODE_ENV: 'test' })).toMatchObject({ dbPath: ':memory:', retentionDays: 90, maxGroups: 2000, maxSamples: 5, warnings: [] });
    expect(readErrorLogConfig({})).toMatchObject({ dbPath: './errors.db' });
    const c = readErrorLogConfig({ ERROR_LOG_DB_PATH: '/data/e.db', ERROR_LOG_RETENTION_DAYS: '0', ERROR_LOG_MAX_GROUPS: 'lots', ERROR_LOG_MAX_SAMPLES: '7' });
    expect(c).toMatchObject({ dbPath: '/data/e.db', retentionDays: 0, maxGroups: 2000, maxSamples: 7 });
    expect(c.warnings).toEqual([expect.stringContaining('ERROR_LOG_MAX_GROUPS')]);
  });
});
