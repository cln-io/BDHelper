/**
 * check_blocklist over a mocked console: the exact BlockedFiles.readRecords request ({page, limit: 20} as the console's
 * own Blocklist page sends it, captured live; never a write method), the captured hash-rule row shape, hash / path /
 * file name / IP (exact and range) matching, paging until the list ends, the 500-rule cap (blocked: null), local
 * newest-first sorting, hidden characters stripped, SHA-1 without a call, refused kinds, list mode with type and offset,
 * console errors (logged), and the pure helpers. Example values only.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, LEGACY_VERSION, type Keys } from './helpers';
import type { McpDeps } from '../../src/mcp/deps';
import { blocklistRow, ipMaskMatcher, matchRule, normPath, sortNewestFirst } from '../../src/mcp/tools/blocklist';

let keys: Keys;
let token: string;
let lines: string[];
const spies: jest.SpyInstance[] = [];

beforeAll(async () => {
  keys = await startJwks();
  token = await mint(keys.rsa);
});
afterAll(() => { keys.server.close(); });
beforeEach(() => {
  lines = [];
  for (const m of ['log', 'warn', 'error'] as const) {
    spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); }));
  }
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

const CONSOLE = 'https://console.example.test';
const MD5 = '0123456789abcdef0123456789abcdef';
const SHA256 = 'ab'.repeat(32);

const hashRule = (id: string, hash: string, algorithm: number, fileName = 'invoice.exe') => ({
  _id: id, type: 1, created: '2026-12-01T10:00:00', source: { type: 3, description: 'example note' }, owner: { userName: 'analyst@example.com' },
  company: { name: 'Example Org' }, specifics: { hash, algorithm, file: { name: fileName }, platforms: [1] },
});
const pathRule = (id: string, path: string) => ({ _id: id, type: 2, created: '2026-12-02T10:00:00', source: { type: 2 }, owner: { userName: 'analyst' }, specifics: { path, platforms: [1, 3] } });
const connRule = (id: string, remote: Record<string, unknown>, local: Record<string, unknown> = { any: true }) => ({
  _id: id, type: 3, created: '2026-12-03T10:00:00', source: { type: 1 }, owner: { userName: 'analyst' },
  specifics: { ruleName: 'block c2', commandLine: '', protocol: 6, direction: 2, ipVersion: 1, remoteAddress: remote, localAddress: local, platforms: [1] },
});

const RULES = [
  hashRule('aaaaaaaaaaaaaaaaaaaaaa01', MD5.toUpperCase(), 2),
  hashRule('aaaaaaaaaaaaaaaaaaaaaa02', SHA256, 1, 'other.dll'),
  pathRule('aaaaaaaaaaaaaaaaaaaaaa03', 'C:\\Users\\Public\\invoice.exe'),
  pathRule('aaaaaaaaaaaaaaaaaaaaaa04', '%TEMP%\\dropper.exe'),
  connRule('aaaaaaaaaaaaaaaaaaaaaa05', { any: false, ipMask: '198.51.100.7', portRange: '443' }),
  connRule('aaaaaaaaaaaaaaaaaaaaaa06', { any: false, ipMask: '203.0.113.0/24' }),
  connRule('aaaaaaaaaaaaaaaaaaaaaa07', { any: true }),
];

/** A console answering BlockedFiles.readRecords from `rules`, 100 per page; every call recorded. */
function consoleWith(rules: unknown[], over: { total?: number; answer?: (page: number) => unknown } = {}) {
  const calls: Array<{ action: string; method: string; data: any }> = [];
  const call = jest.fn(async (action: string, method: string, data: any) => {
    calls.push({ action, method, data: JSON.parse(JSON.stringify(data)) });
    if (`${action}.${method}` !== 'BlockedFiles.readRecords') throw new Error(`unexpected ${action}.${method}`);
    if (over.answer) return over.answer(data.page);
    const start = (data.page - 1) * data.limit;
    return { result: { total: over.total ?? rules.length, data: rules.slice(start, start + data.limit) } };
  });
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
  return { hunting: { port: { call, company: async () => ({ id: '0123456789abcdef01234567', name: 'Example Org' }) }, console: gate }, calls };
}

async function call(deps: Omit<McpDeps, 'config'>, args: Record<string, unknown>) {
  const { app } = makeApp(baseEnv(keys, { BITDEFENDER_BASE_URL: CONSOLE }), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'check_blocklist', arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  if (msg.error) return { isError: true, json: { error: 'rpc_error', rpc: msg.error } as any };
  return { isError: msg.result?.isError === true, json: toolJson(msg) };
}

describe('check_blocklist: console request', () => {
  test('sends exactly what the console\'s Blocklist page sends: BlockedFiles.readRecords {page, limit: 20}, no sort / dir / filter', async () => {
    const c = consoleWith(RULES);
    const r = await call({ hunting: c.hunting }, { indicator: MD5 });
    expect(r.isError).toBe(false);
    expect(c.calls).toHaveLength(1);
    expect(c.calls[0]).toEqual({ action: 'BlockedFiles', method: 'readRecords', data: { page: 1, limit: 20 } });
    expect(r.json.consoleUrl).toBe(`${CONSOLE}/#!/blocklist`);
    expect(r.json.evidence).toMatch(/captured live/);
    expect(r.json.evidence).toMatch(/not yet seen on the wire/);
  });

  test('pages of 20 until the list ends; past 25 pages (500 rules) the answer is unknown (blocked: null), never "not blocked"', async () => {
    const many = Array.from({ length: 600 }, (_, i) => pathRule(`bbbbbbbbbbbbbbbbbbbb${String(i).padStart(4, '0')}`, `C:\\Example\\tool${i}.exe`));
    const c = consoleWith(many);
    const r = await call({ hunting: c.hunting }, { indicator: MD5 });
    expect(c.calls.map(x => x.data.page)).toEqual(Array.from({ length: 25 }, (_, i) => i + 1));
    expect(c.calls.every(x => x.data.limit === 20 && Object.keys(x.data).length === 2)).toBe(true);
    expect(r.json.blocked).toBeNull();
    expect(r.json.scan).toMatchObject({ rulesRead: 500, consoleTotal: 600, complete: false, cap: 500 });
    expect(r.json.summary).toMatch(/unknown/);

    const small = consoleWith(many.slice(0, 50));
    const r2 = await call({ hunting: small.hunting }, { indicator: MD5 });
    expect(small.calls).toHaveLength(3);
    expect(r2.json.blocked).toBe(false);
    expect(r2.json.scan.complete).toBe(true);
  });

  test('a short page below the console total, unreadable rows or repeated pages never give "not blocked"', async () => {
    const page = Array.from({ length: 100 }, (_, i) => pathRule(`cccccccccccccccccccc${String(i).padStart(4, '0')}`, `C:\\Example\\t${i}.exe`));
    const short = consoleWith([], { answer: () => ({ result: { total: 200, data: [] } }) });
    const a = await call({ hunting: short.hunting }, { indicator: MD5 });
    expect(a.json.blocked).toBeNull();
    expect(a.json.scan.problems[0]).toMatch(/counts 200/);
    const holes = consoleWith([], { answer: () => ({ result: { total: 3, data: [null, {}, page[0]] } }) });
    const b = await call({ hunting: holes.hunting }, { indicator: MD5 });
    expect(b.json.blocked).toBeNull();
    expect(b.json.scan.problems[0]).toMatch(/2 row\(s\) of page 1/);
    const stringTotal = consoleWith([], { answer: () => ({ result: { total: '120', data: page.slice(0, 20) } }) });
    expect((await call({ hunting: stringTotal.hunting }, { indicator: MD5 })).json.blocked).toBeNull();
    const overTotal = consoleWith([], { answer: () => ({ result: { total: 90, data: page } }) });
    expect((await call({ hunting: overTotal.hunting }, { indicator: MD5 })).json.blocked).toBeNull();
    const noSpecifics = consoleWith([], { answer: () => ({ result: { total: 1, data: [{ _id: 'x', type: 2 }] } }) });
    expect((await call({ hunting: noSpecifics.hunting }, { indicator: 'C:\\x\\y.exe' })).json.blocked).toBeNull();
    const repeat = consoleWith([], { answer: (p: number) => ({ result: { total: 150, data: p === 1 ? page : page.slice(0, 50) } }) });
    const c = await call({ hunting: repeat.hunting }, { indicator: MD5 });
    expect(c.json.blocked).toBeNull();
    expect(c.json.scan.problems.join(' ')).toMatch(/came twice/);
    // A total that moves between pages (a rule removed mid-read can shift another past the pages): unknown
    const rows = Array.from({ length: 40 }, (_, i) => pathRule(`dddddddddddddddddddd${String(i).padStart(4, '0')}`, `C:\\Example\\d${i}.exe`));
    const moving = consoleWith([], { answer: (p: number) => ({ result: { total: p === 1 ? 41 : 40, data: rows.slice((p - 1) * 20, p * 20) } }) });
    const d = await call({ hunting: moving.hunting }, { indicator: MD5 });
    expect(d.json.blocked).toBeNull();
    expect(d.json.scan.problems.join(' ')).toMatch(/changed from 41 to 40/);
    // A hash rule whose hash is not plain hex (here with a hidden character) is not a readable rule: unknown
    const hidden = consoleWith([], { answer: () => ({ result: { total: 1, data: [hashRule('aaaaaaaaaaaaaaaaaaaaaa41', `${MD5.slice(0, 8)}\u200b${MD5.slice(8)}`, 2)] } }) });
    expect((await call({ hunting: hidden.hunting }, { indicator: MD5 })).json.blocked).toBeNull();
  });

  test('an empty indicator is refused (omitting it lists)', async () => {
    const c = consoleWith(RULES);
    for (const indicator of ['   ', '""']) {
      const r = await call({ hunting: c.hunting }, { indicator });
      expect(r.json.error).toBe('invalid_argument');
    }
    expect(c.calls).toHaveLength(0);
  });
});

describe('check_blocklist: matching', () => {
  test('MD5 and SHA-256 match case-insensitively on hash rules; another hash is not blocked', async () => {
    const c = consoleWith(RULES);
    const md5 = await call({ hunting: c.hunting }, { indicator: MD5 });
    expect(md5.json).toMatchObject({ kind: 'md5', kindSource: 'detected', blocked: true });
    expect(md5.json.matches.items).toHaveLength(1);
    expect(md5.json.matches.items[0]).toMatchObject({ match: 'exact', field: 'hash', id: 'aaaaaaaaaaaaaaaaaaaaaa01', type: 'hash', algorithm: 'md5', fileName: 'invoice.exe', source: 'manual', note: 'example note', platforms: ['windows'] });
    const sha = await call({ hunting: c.hunting }, { indicator: SHA256.toUpperCase() });
    expect(sha.json).toMatchObject({ kind: 'sha256', blocked: true, indicator: SHA256 });
    const none = await call({ hunting: c.hunting }, { indicator: 'cd'.repeat(32) });
    expect(none.json.blocked).toBe(false);
    expect(none.json.matches.total).toBe(0);
  });

  test('a path matches its rule exactly (case and separators ignored); the same file name elsewhere is file_name, not blocked', async () => {
    const c = consoleWith(RULES);
    const exact = await call({ hunting: c.hunting }, { indicator: 'c:/users/public/INVOICE.exe' });
    expect(exact.json.kind).toBe('path');
    expect(exact.json.blocked).toBe(true);
    expect(exact.json.matches.items.map((m: any) => [m.id, m.match])).toEqual([
      ['aaaaaaaaaaaaaaaaaaaaaa03', 'exact'], ['aaaaaaaaaaaaaaaaaaaaaa01', 'file_name'],
    ]);
    // Same name as a path rule elsewhere and as a hash rule's file: the hash rule leaves it open (the file may have that hash)
    const elsewhere = await call({ hunting: c.hunting }, { indicator: 'D:\\Downloads\\invoice.exe' });
    expect(elsewhere.json.blocked).toBeNull();
    expect(elsewhere.json.matches.items.map((m: any) => [m.id, m.match])).toEqual([
      ['aaaaaaaaaaaaaaaaaaaaaa03', 'file_name'], ['aaaaaaaaaaaaaaaaaaaaaa01', 'file_name'],
    ]);
    expect(elsewhere.json.summary).toMatch(/SHA-256/);
    // Only a path rule elsewhere: not blocked
    const onlyPath = await call({ hunting: consoleWith([pathRule('aaaaaaaaaaaaaaaaaaaaaa31', 'C:\\Users\\Public\\invoice.exe')]).hunting }, { indicator: 'D:\\Downloads\\invoice.exe' });
    expect(onlyPath.json.blocked).toBe(false);
    expect(onlyPath.json.summary).toMatch(/same file name in another folder/);
    // A rule path with variables may be this folder: unknown, not "not blocked"
    const variable = await call({ hunting: c.hunting }, { indicator: 'C:\\Users\\jdoe\\AppData\\Local\\Temp\\dropper.exe' });
    expect(variable.json.blocked).toBeNull();
    expect(variable.json.matches.items).toEqual([expect.objectContaining({ id: 'aaaaaaaaaaaaaaaaaaaaaa04', match: 'file_name', path: '%TEMP%\\dropper.exe' })]);
    expect(variable.json.summary).toMatch(/%TEMP%/);
    // A bare file name cannot tell the folder: unknown with the candidate rule
    const name = await call({ hunting: c.hunting }, { indicator: 'dropper.exe' });
    expect(name.json.kind).toBe('file');
    expect(name.json.blocked).toBeNull();
    expect(name.json.matches.total).toBe(1);
    const nowhere = await call({ hunting: c.hunting }, { indicator: 'absent.exe' });
    expect(nowhere.json.blocked).toBe(false);
  });

  test('Linux-only path rules compare case-sensitively; a literal [.] in a path is not refanged', async () => {
    const linux = { ...pathRule('aaaaaaaaaaaaaaaaaaaaaa11', '/opt/Agent/run'), specifics: { path: '/opt/Agent/run', platforms: [2] } };
    const bracket = pathRule('aaaaaaaaaaaaaaaaaaaaaa12', 'C:\\Tools\\a[.]b.exe');
    const c = consoleWith([linux, bracket]);
    const other = await call({ hunting: c.hunting }, { indicator: '/opt/agent/run' });
    expect(other.json.blocked).toBe(false);
    expect(other.json.matches.items.map((m: any) => m.match)).toEqual(['file_name']);
    expect((await call({ hunting: c.hunting }, { indicator: '/opt/Agent/run' })).json.blocked).toBe(true);
    const lit = await call({ hunting: c.hunting }, { indicator: 'C:\\Tools\\a[.]b.exe' });
    expect(lit.json).toMatchObject({ blocked: true, indicator: 'C:\\Tools\\a[.]b.exe' });
    expect(lit.json.refanged).toBeUndefined();
    // Without Windows among the platforms a backslash is part of the name; trailing spaces are kept
    const mixed = { ...pathRule('aaaaaaaaaaaaaaaaaaaaaa13', '/opt/a\\b'), specifics: { path: '/opt/a\\b', platforms: [2, 3] } };
    const spaced = { ...pathRule('aaaaaaaaaaaaaaaaaaaaaa14', '/tmp/tool '), specifics: { path: '/tmp/tool ', platforms: [2] } };
    const c2 = consoleWith([mixed, spaced]);
    expect((await call({ hunting: c2.hunting }, { indicator: '/opt/a/b' })).json.blocked).toBe(false);
    expect((await call({ hunting: c2.hunting }, { indicator: '/OPT/A\\B', kind: 'path' })).json.blocked).toBe(true);
    expect((await call({ hunting: c2.hunting }, { indicator: '/tmp/tool' })).json.blocked).toBe(false);
  });

  test('an IP matches a connection rule exactly or inside its range; "any" rules do not count; defanged input', async () => {
    const c = consoleWith(RULES);
    const exact = await call({ hunting: c.hunting }, { indicator: '198[.]51[.]100[.]7' });
    expect(exact.json).toMatchObject({ kind: 'ip', blocked: true, refanged: true, indicator: '198.51.100.7' });
    expect(exact.json.matches.items).toEqual([expect.objectContaining({ id: 'aaaaaaaaaaaaaaaaaaaaaa05', match: 'exact', field: 'remoteAddress.ipMask', type: 'connection' })]);
    expect(exact.json.matches.items[0].connection).toMatchObject({ ruleName: 'block c2', remote: { any: false, ipMask: '198.51.100.7', portRange: '443' } });
    const range = await call({ hunting: c.hunting }, { indicator: '203.0.113.99' });
    expect(range.json.blocked).toBe(true);
    expect(range.json.matches.items[0]).toMatchObject({ id: 'aaaaaaaaaaaaaaaaaaaaaa06', match: 'in_range' });
    expect(exact.json.matches.items[0].limitedTo).toEqual(['remote port 443', 'direction 2', 'protocol 6']);
    expect(exact.json.summary).toMatch(/limitedTo/);
    const none = await call({ hunting: c.hunting }, { indicator: '192.0.2.1' });
    expect(none.json.blocked).toBe(false);
    expect(none.json.matchedOn).toMatch(/"any" addresses do not count/);
  });

  test('an "any" address with a leftover ipMask is no match; an IPv4-mapped IPv6 address does not match an IPv4 rule', async () => {
    const c = consoleWith([connRule('aaaaaaaaaaaaaaaaaaaaaa21', { any: true, ipMask: '192.0.2.0/24' }), connRule('aaaaaaaaaaaaaaaaaaaaaa22', { any: false, ipMask: '198.51.100.0/24' })]);
    expect((await call({ hunting: c.hunting }, { indicator: '192.0.2.5' })).json.blocked).toBe(false);
    expect((await call({ hunting: c.hunting }, { indicator: '::ffff:198.51.100.5' })).json.blocked).toBe(false);
    expect((await call({ hunting: c.hunting }, { indicator: '198.51.100.5' })).json.blocked).toBe(true);
  });

  test('SHA-1 answers without a console call; a domain is refused (logged without the value)', async () => {
    const c = consoleWith(RULES);
    const sha1 = await call({ hunting: c.hunting }, { indicator: 'a'.repeat(40) });
    expect(sha1.json).toMatchObject({ kind: 'sha1', blocked: false });
    expect(sha1.json.summary).toMatch(/MD5 and SHA-256/);
    expect(c.calls).toHaveLength(0);
    const dom = await call({ hunting: c.hunting }, { indicator: 'bad.example.com' });
    expect(dom.isError).toBe(true);
    expect(dom.json.error).toBe('invalid_argument');
    expect(dom.json.message).toMatch(/find_incidents_by_indicator/);
    expect(lines.some(l => l.startsWith('[mcp] tool check_blocklist failed (invalid_argument)') && !l.includes('bad.example.com'))).toBe(true);
    const badKind = await call({ hunting: c.hunting }, { indicator: 'xyz', kind: 'md5' });
    expect(badKind.json.error).toBe('invalid_argument');
    expect(c.calls).toHaveLength(0);
  });
});

/**
 * Hash rules in the shape captured from the live console's Blocklist page (2026-12-10), example values only:
 * company {id, name}, owner {id, userName}, created without an offset, source {type, description}, no platforms.
 */
const CAPTURED_SHA = '3f'.repeat(32);
const CAPTURED = [
  {
    _id: '0123456789abcdef0123a001', type: 1, company: { id: '0123456789abcdef0123c001', name: 'Example Org' },
    created: '2026-04-09T20:27:09', owner: { id: '0123456789abcdef0123d001', userName: 'analyst@example.org' },
    source: { type: 1, description: '#14575' }, specifics: { algorithm: 1, hash: CAPTURED_SHA, file: { name: 'example.exe' } },
  },
  {
    _id: '0123456789abcdef0123a002', type: 1, company: { id: '0123456789abcdef0123c001', name: 'Example Org' },
    created: '2026-05-01T08:00:00', owner: { id: '0123456789abcdef0123d001', userName: 'analyst@example.org' },
    source: { type: 3, description: 'blocked after review​‮ of the example sample' },
    specifics: { algorithm: 1, hash: 'c4'.repeat(32), file: { name: 'exa​mple⁦.dll' } },
  },
];

describe('check_blocklist: the captured console shape', () => {
  test('a captured hash-rule row parses field by field; created stays as given (no offset, not called UTC)', async () => {
    const c = consoleWith([], { answer: () => ({ result: { data: CAPTURED, total: 2 } }) });
    const r = await call({ hunting: c.hunting }, { indicator: CAPTURED_SHA.toUpperCase() });
    expect(c.calls[0].data).toEqual({ page: 1, limit: 20 });
    expect(r.json).toMatchObject({ kind: 'sha256', blocked: true });
    expect(r.json.scan).toMatchObject({ rulesRead: 2, consoleTotal: 2, complete: true });
    expect(r.json.matches.items).toEqual([{
      match: 'exact', field: 'hash', id: '0123456789abcdef0123a001', type: 'hash', hash: CAPTURED_SHA, algorithm: 'sha256',
      fileName: 'example.exe', source: 'incident', note: '#14575', createdBy: 'analyst@example.org', created: '2026-04-09T20:27:09', company: 'Example Org',
    }]);
    expect(r.json.matches.items[0].platforms).toBeUndefined();
    expect(r.json.timesNote).toMatch(/without a UTC offset.*not.*UTC/);
    expect(JSON.stringify(r.json)).not.toMatch(/2026-04-09T20:27:09(Z|\+)/);
  });

  test('the note and the file name are stripped of hidden characters (as incident notes are)', async () => {
    const c = consoleWith([], { answer: () => ({ result: { data: CAPTURED, total: 2 } }) });
    const r = await call({ hunting: c.hunting }, { type: 'hash' });
    const manual = r.json.items.find((x: any) => x.id === '0123456789abcdef0123a002');
    expect(manual).toMatchObject({ source: 'manual', note: 'blocked after review of the example sample', fileName: 'example.dll' });
    expect(JSON.stringify(r.json)).not.toMatch(/[​‮⁦]/);
    // Newest first by created although the console answered oldest first
    expect(r.json.items.map((x: any) => x.id)).toEqual(['0123456789abcdef0123a002', '0123456789abcdef0123a001']);
  });
});

describe('check_blocklist: list mode and errors', () => {
  test('no indicator lists the rules sorted here by created, newest first (no sort is sent), type filter, offset paging with next', async () => {
    const c = consoleWith(RULES);
    const all = await call({ hunting: c.hunting }, { limit: 3 });
    expect(all.json).toMatchObject({ total: 7, returned: 3, offset: 0, truncated: true, next_offset: 3, next: 'check_blocklist with the same arguments and offset 3' });
    // The console answers oldest first here (hash rules 12-01, path 12-02, connection 12-03): the newest come first
    expect(all.json.items.map((x: any) => x.id)).toEqual(['aaaaaaaaaaaaaaaaaaaaaa05', 'aaaaaaaaaaaaaaaaaaaaaa06', 'aaaaaaaaaaaaaaaaaaaaaa07']);
    expect(all.json.timesNote).toMatch(/without a UTC offset/);
    const last = await call({ hunting: c.hunting }, { offset: 5 });
    expect(last.json.items.map((x: any) => x.id)).toEqual(['aaaaaaaaaaaaaaaaaaaaaa01', 'aaaaaaaaaaaaaaaaaaaaaa02']);
    const conn = await call({ hunting: c.hunting }, { type: 'connection', offset: 1 });
    expect(conn.json).toMatchObject({ total: 3, returned: 2, truncated: false, next_offset: null, filters: { type: 'connection' } });
    expect(conn.json.items.every((x: any) => x.type === 'connection')).toBe(true);
  });

  test('a console exception or an answer without a list is console_error, logged at the default level', async () => {
    const c = consoleWith([], { answer: () => ({ type: 'exception', message: 'Example failure' }) });
    const r = await call({ hunting: c.hunting }, { indicator: MD5 });
    expect(r.isError).toBe(true);
    expect(r.json).toMatchObject({ error: 'console_error', retryable: true });
    expect(lines.some(l => l.includes('check_blocklist') && l.includes('Example failure'))).toBe(true);
    const empty = consoleWith([], { answer: () => ({ result: null }) });
    const r2 = await call({ hunting: empty.hunting }, {});
    expect(r2.json.error).toBe('console_error');
    expect(lines.some(l => l.startsWith('[mcp] tool check_blocklist failed (console_error)'))).toBe(true);
  });

  test('without a console session: console_unavailable and no call', async () => {
    const c = consoleWith(RULES);
    c.hunting.console.isAuthenticated = () => false;
    const r = await call({ hunting: c.hunting }, { indicator: MD5 });
    expect(r.json.error).toBe('console_unavailable');
    expect(c.calls).toHaveLength(0);
  });
});

describe('check_blocklist: helpers', () => {
  test('ipMaskMatcher: address, prefix, dotted mask, IPv6; junk = null', () => {
    expect(ipMaskMatcher('198.51.100.7')!('198.51.100.7')).toBe(true);
    expect(ipMaskMatcher('198.51.100.7')!('198.51.100.8')).toBe(false);
    expect(ipMaskMatcher('203.0.113.0/24')!('203.0.113.200')).toBe(true);
    expect(ipMaskMatcher('203.0.113.0/255.255.255.0')!('203.0.113.200')).toBe(true);
    expect(ipMaskMatcher('203.0.113.0/255.255.255.0')!('203.0.114.1')).toBe(false);
    expect(ipMaskMatcher('2001:db8::/32')!('2001:db8::1')).toBe(true);
    expect(ipMaskMatcher('not an ip')).toBeNull();
    expect(ipMaskMatcher('203.0.113.0/255.0.255.0')).toBeNull();
    expect(ipMaskMatcher('203.0.113.0/0.255.255.0')).toBeNull();
    expect(ipMaskMatcher('192.0.2.0/24/junk')).toBeNull();
    expect(ipMaskMatcher('192.0.2.0/255.255.255.255')!('192.0.2.0')).toBe(true);
    expect(ipMaskMatcher('192.0.2.0/24')!('::ffff:192.0.2.1')).toBe(false);
  });

  test('normPath and matchRule; blocklistRow keeps unknown enum values visible', () => {
    expect(normPath('C:/Users//Public/')).toBe('c:\\users\\public');
    expect(normPath('\\\\server\\share\\x.exe')).toBe('\\\\server\\share\\x.exe');
    expect(normPath('C:\\')).toBe('c:\\');
    expect(normPath('C:')).toBe('c:');
    expect(normPath('/opt/Agent//x/', true)).toBe('/opt/Agent/x');
    expect(normPath('/', true)).toBe('/');
    expect(matchRule('md5', MD5, hashRule('x', MD5, 2))).toEqual({ match: 'exact', field: 'hash' });
    expect(matchRule('md5', MD5, pathRule('x', MD5))).toBeNull();
    expect(blocklistRow({ _id: 'x', type: 9, source: { type: 7 }, specifics: { platforms: [5] } })).toMatchObject({ type: 'type_9', source: 'source_7', platforms: ['platform_5'] });
  });

  test('connection rows use the grid\'s filter field paths; text values are clipped and stripped', () => {
    const row = blocklistRow({
      _id: 'x', type: 3, specifics: {
        ruleName: 'r\u200b1', commandLine: 'C:\\x.exe', protocol: 'tcp\u202e', direction: 2, ipVersion: 1,
        localAddress: { any: true }, remoteAddress: { any: false, ipMask: '198.51.100.0/24', portRange: '443-444' },
        directlyConnected: { enable: true, remoteMac: '00:00:5e:00:53:01' },
      },
    });
    expect(row.connection).toEqual({
      ruleName: 'r1', commandLine: 'C:\\x.exe', protocol: 'tcp', customProtocol: null, direction: 2, ipVersion: 1,
      local: { any: true, ipMask: null, portRange: null }, remote: { any: false, ipMask: '198.51.100.0/24', portRange: '443-444' },
      directlyConnected: true, remoteMac: '00:00:5e:00:53:01',
    });
  });

  test('sortNewestFirst: by created as text, undated last, ties keep the console order', () => {
    const rows = [{ id: 1, created: '2026-01-01T00:00:00' }, { id: 2 }, { id: 3, created: '2026-02-01T00:00:00' }, { id: 4, created: '2026-01-01T00:00:00' }];
    expect(sortNewestFirst(rows).map(r => r.id)).toEqual([3, 1, 4, 2]);
  });
});
