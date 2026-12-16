/**
 * Console activity: time handling, row mapping, labels, the windowed reader (paging, exceeds-limit halving, skip,
 * resume), the session log ZIP checks and ANSI stripping. Invented fixtures only.
 */
import zlib from 'zlib';
import {
  consoleFilterTime, readActivityRange, stripAnsi, summarizeDetails, toActivityRow, verifyTranscriptZip, wallTime, SESSION_TEXT_MAX_BYTES, SESSION_ZIP_MAX_BYTES,
} from '../../src/dashboard/activity.js';
import { activityActionLabel, activityModelLabel, LOG_ACTIONS, LOG_MODELS } from '../../src/dashboard/activity-labels.js';
import { DAY, ESC, FakeActivity, TRANSCRIPT, ZONE, rec, zip } from './activity-fixtures.js';

describe('console time', () => {
  it('formats created[min]/[max] as Europe/Amsterdam wall time with the offset in force (winter / summer)', () => {
    expect(consoleFilterTime(Date.parse('2026-11-10T09:00:00Z'), ZONE)).toBe('2026-11-10T10:00:00+01:00');
    expect(consoleFilterTime(Date.parse('2026-07-10T09:00:00Z'), ZONE)).toBe('2026-07-10T11:00:00+02:00');
    expect(wallTime(Date.parse('2026-11-10T23:30:00Z'), ZONE)).toBe('2026-11-11T00:30:00');
  });

  it('reads offset-less created as Europe/Amsterdam time', () => {
    const r = toActivityRow(rec(0, { created: '2026-11-10T10:00:00' }), ZONE);
    expect(r?.createdMs).toBe(Date.parse('2026-11-10T09:00:00Z'));
  });
});

describe('row mapping and labels', () => {
  it('maps the captured structure to indexed columns', () => {
    const r = toActivityRow(rec(Date.parse('2026-11-10T09:00:00Z'), { model: 96, action: 97, details: { endpointName: 'LAB-0001', streamId: 'sock0000000000000001-x', started: '2026-11-10T09:59:00', ended: '2026-11-10T10:00:00', downloadedFiles: [{ path: 'C:\\a.txt', name: 'a.txt' }], uploadedFiles: [] } }), ZONE)!;
    expect(r).toMatchObject({ userName: 'alice.admin', userIp: '10.0.0.1', roleName: 'Company Administrator', model: 96, action: 97, targetName: 'alice.admin', streamId: 'sock0000000000000001-x' });
    expect(r.search).toContain('lab-0001');
    expect(r.search).toContain('session ended');
    expect(summarizeDetails(96, 97, r.details)).toBe('Endpoint LAB-0001 · 1 min 0 s · 1 file downloaded');
  });

  it('drops records without a usable id or time', () => {
    expect(toActivityRow({ ...rec(0), _id: '../x' }, ZONE)).toBeNull();
    expect(toActivityRow({ ...rec(0), created: 'yesterday' }, ZONE)).toBeNull();
  });

  it('summarises the detail variants of the capture', () => {
    expect(summarizeDetails(0, 1, { newDevice: true })).toBe('New device');
    expect(summarizeDetails(0, 1, { newDevice: false })).toBe('');
    expect(summarizeDetails(32, 33, { status: 2 })).toBe('Status: Investigating');
    expect(summarizeDetails(1, 5, { role: { roleId: 'r', name: 'Reporter' } })).toBe('Role: Reporter');
    expect(summarizeDetails(4, 154, { items: [{ source: { filePath: 'C:\\x.exe' } }] })).toBe('C:\\x.exe');
    expect(summarizeDetails(41, 5, { identityProvider: {}, companyName: 'Example' })).toBe('Changed: identityProvider, companyName');
  });

  it('labels every captured (model, action) combination and never answers blank', () => {
    const combos = [[0, 1], [0, 2], [0, 48], [0, 52], [1, 4], [1, 5], [32, 33], [32, 115], [41, 5], [96, 96], [96, 97], [4, 154]];
    for (const [m, a] of combos) {
      expect(activityModelLabel(m)).not.toMatch(/^Area /);
      expect(activityActionLabel(a)).not.toMatch(/^Action /);
    }
    expect(activityActionLabel(96)).toBe('Session Started');
    expect(activityActionLabel(154)).toBe('Retrieved quarantined file');
    expect(activityModelLabel(96)).toBe('Remote Shell Connection');
    expect(activityActionLabel(9999)).toBe('Action 9999');
    expect(activityModelLabel(9999)).toBe('Area 9999');
    expect(activityActionLabel(24)).toBe('Publish fast'); // a code without a console label: its constant, humanised
    expect(Object.keys(LOG_ACTIONS).length).toBeGreaterThan(150);
    expect(Object.keys(LOG_MODELS).length).toBeGreaterThan(70);
  });
});

describe('readActivityRange', () => {
  const t0 = Date.parse('2026-11-01T00:00:00Z');

  it('pages ASC with inclusive second bounds and stops on a short page', async () => {
    const c = new FakeActivity();
    for (let i = 0; i < 250; i++) c.records.push(rec(t0 + i * 60_000));
    const r = await readActivityRange(c, t0, t0 + DAY, { zone: ZONE, maxPages: 10, pageSize: 100 });
    expect(r).toMatchObject({ done: true, pages: 3, splits: 0, completeThroughMs: t0 + DAY });
    expect(r.rows).toHaveLength(250);
    expect(c.calls[0]).toMatchObject({ createdMin: '2026-11-01T01:00:00+01:00', createdMax: '2026-11-02T00:59:59+01:00', page: 1, limit: 100, dir: 'ASC' });
  });

  it('halves a window the console refuses as too large and reads both halves in order', async () => {
    const c = new FakeActivity();
    c.limit = 40;
    for (let i = 0; i < 100; i++) c.records.push(rec(t0 + i * 600_000));
    const r = await readActivityRange(c, t0, t0 + DAY, { zone: ZONE, maxPages: 50, pageSize: 100 });
    expect(r.done).toBe(true);
    expect(r.splits).toBeGreaterThan(0);
    expect(new Set(r.rows.map(x => x._id)).size).toBe(100);
    const created = r.rows.map(x => String(x.created));
    expect(created).toEqual([...created].sort());
  });

  it('skips a 1 s window that is refused even so (reported, not a failure)', async () => {
    const c = new FakeActivity();
    c.limit = 3;
    for (let i = 0; i < 5; i++) c.records.push(rec(t0 + 3_600_000)); // five records in one second
    c.records.push(rec(t0 + 7_200_000));
    const r = await readActivityRange(c, t0, t0 + 4 * 3_600_000, { zone: ZONE, maxPages: 200, pageSize: 100 });
    expect(r.done).toBe(true);
    expect(r.skipped).toEqual([{ from: t0 + 3_600_000, to: t0 + 3_601_000 }]);
    expect(r.rows).toHaveLength(1);
  });

  it('stops at the page budget with a resume point and goes on from it (records of one second included)', async () => {
    const c = new FakeActivity();
    for (let i = 0; i < 350; i++) c.records.push(rec(t0 + 1000)); // 350 records in the same second
    const a = await readActivityRange(c, t0, t0 + DAY, { zone: ZONE, maxPages: 2, pageSize: 100 });
    expect(a.done).toBe(false);
    expect(a.completeThroughMs).toBe(t0);
    expect(a.resume).toEqual({ from: t0, to: t0 + DAY, page: 2 }); // one page early
    const b = await readActivityRange(c, t0, t0 + DAY, { zone: ZONE, maxPages: 5, pageSize: 100, resume: a.resume });
    expect(b.done).toBe(true);
    expect(new Set([...a.rows, ...b.rows].map(x => x._id)).size).toBe(350);
  });

  it('passes other errors through', async () => {
    const c = new FakeActivity();
    c.listError = new Error('socket hang up');
    await expect(readActivityRange(c, t0, t0 + DAY, { zone: ZONE, maxPages: 5 })).rejects.toThrow('socket hang up');
  });
});

describe('verifyTranscriptZip', () => {
  const ok = zip([{ name: 'LAB-0001_session.txt', content: Buffer.from(TRANSCRIPT) }]);

  it('accepts the console shape and extracts the text', () => {
    const v = verifyTranscriptZip(ok);
    expect(v.text).toBe(TRANSCRIPT);
    expect(v.entryName).toBe('LAB-0001_session.txt');
    expect(v.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(verifyTranscriptZip(zip([{ name: 'a.txt', content: Buffer.from('x'), stored: true }])).text).toBe('x');
  });

  it('rejects what is not a small single text ZIP', () => {
    expect(() => verifyTranscriptZip(Buffer.from('<html>login</html>'.padEnd(40)))).toThrow(/not a ZIP/);
    expect(() => verifyTranscriptZip(zip(Array.from({ length: 5 }, (_, i) => ({ name: `${i}.txt`, content: Buffer.from('x') }))))).toThrow(/5 entries/);
    expect(() => verifyTranscriptZip(zip([{ name: 'a.exe', content: Buffer.from('x') }]))).toThrow(/no text entry/);
    expect(() => verifyTranscriptZip(zip([{ name: 'a.txt', content: Buffer.from('x'), flags: 1 }]))).toThrow(/encrypted/);
    expect(() => verifyTranscriptZip(zip([{ name: 'a.txt', content: Buffer.from('xyz'), crc: 1 }]))).toThrow(/CRC/);
    expect(() => verifyTranscriptZip(Buffer.alloc(SESSION_ZIP_MAX_BYTES + 1, 0x50))).toThrow(/larger/);
  });

  it('is zip-bomb safe: declared and actual sizes are capped', () => {
    expect(() => verifyTranscriptZip(zip([{ name: 'a.txt', content: Buffer.from('x'), usize: SESSION_TEXT_MAX_BYTES + 1 }]))).toThrow(/entry larger/);
    // 40 MiB of zeros deflates to ~40 KB but declares a small size: inflate stops at the cap
    const big = Buffer.alloc(40 * 1024 * 1024);
    const bomb = zip([{ name: 'a.txt', content: big, usize: 100 }]);
    expect(zlib.deflateRawSync(big).length).toBeLessThan(SESSION_ZIP_MAX_BYTES);
    expect(() => verifyTranscriptZip(bomb)).toThrow(/does not inflate|size mismatch/);
  });
});

describe('stripAnsi', () => {
  it('removes CSI / OSC / private-mode sequences and resolves carriage-return overwrites', () => {
    const out = stripAnsi(TRANSCRIPT);
    expect(out).not.toContain(ESC);
    expect(out).toContain('alice@LAB-0001:~$ whoami');
    expect(out).toContain('step 22');
    expect(out).not.toContain('step 1\r');
    expect(out).not.toMatch(/[\x00-\x08\x0b-\x1f\x7f]/);
    // HTML stays text (the page renders it with textContent; the route serves text/plain)
    expect(out).toContain('<img src=x onerror=alert(1)>');
  });

  it('applies backspaces and keeps tabs', () => {
    expect(stripAnsi('ab\bc\td')).toBe('ac\td');
    expect(stripAnsi(`${ESC}[31mred${ESC}[0m ${ESC}[2K${ESC}[1Gok`)).toBe('red ok');
  });
});
