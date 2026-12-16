/**
 * The operator CLI (src/cli, docs/cli.md): every command against fixture databases in a temp DATA_DIR and a mock
 * loopback server; the databases are byte-for-byte unchanged afterwards; no seeded secret appears in any output; the
 * help text, the command table and docs/cli.md cannot drift apart.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { COMMAND_NAMES, COMMAND_TABLE, USAGE } from '../../src/cli/commands';
import { makeFixture, mockServer, run, SECRETS, type Fixture, type MockServer, type RunResult } from './fixtures';

jest.setTimeout(60_000);

let fx: Fixture;
let srv: MockServer;

const leaks = (text: string): string[] => {
  const values = [...Object.values(SECRETS), Buffer.from(SECRETS.password).toString('base64')];
  return values.filter(v => text.includes(v));
};

/** sha256 of every file; mtime of the database files themselves. */
function snapshot(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of fs.readdirSync(dir).sort()) {
    const p = path.join(dir, f);
    out[f] = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex') + (f.endsWith('.db') ? `:${fs.statSync(p).mtimeMs}` : '');
  }
  return out;
}

const STATE = {
  headline: 'Console login failing',
  findings: [{ code: 'auth_failing', severity: 'critical', title: 'Login rejected', detail: `password ${SECRETS.password} refused`, remediation: 'Fix the password' }],
  recentErrors: [{ ts: '2026-12-16T00:00:00Z', level: 'error', msg: `token=${SECRETS.diagnose}&x=1 PHPSESSID=${SECRETS.cookie}` }],
};

beforeAll(async () => {
  fx = await makeFixture();
  srv = await mockServer({
    'GET /api/health': () => ({ body: { status: 'degraded', version: '1.0.0-dev', services: { authentication: { connected: false, lastError: `seed ${SECRETS.seed} rejected` } } } }),
    'GET /health': () => ({ body: { status: 'degraded', build: { version: '1.0.0-dev', gitSha: null } } }),
    'GET /dashboard/api/health': () => ({ body: { level: 'warning', items: [{ level: 'warning', reason: `Hostname index stale, key ${SECRETS.apiKey}` }] } }),
    'GET /api/diagnose/state': () => ({ body: STATE }),
    'GET /api/auth/status': () => ({ body: { authenticated: true, state: 'ok', session: { phpsessid: true, deviceId: true, csrfToken: true }, lastAuthError: null } }),
    'POST /api/diagnose/rpc': body => ({ body: { success: true, ms: 12, classification: { kind: 'result' }, response: { status: 200, body: { echo: JSON.parse(body), smtp: SECRETS.smtp } } } }),
    'GET /api/diagnose': () => ({ body: { summary: { pass: 2, fail: 1, skip: 3, failed: ['login'] }, stages: [{ id: 'product_info', status: 'pass', ms: 10 }, { id: 'login', status: 'fail', ms: 5, hint: `check ${SECRETS.password}` }] } }),
    'POST /dashboard/api/mail/test': () => ({ body: { ok: true, durationMs: 33, response: `250 accepted ${SECRETS.smtp}`, from: 'bdhelper@corp.example', notificationsOn: true } }),
    'POST /mcp': () => ({ body: { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: `{"hosts":[],"note":"${SECRETS.archive}"}` }] } } }),
  });
});

afterAll(async () => {
  await srv.close();
  fx.cleanup();
});

const live = (): NodeJS.ProcessEnv => ({ ...fx.env, PORT: String(srv.port) });

describe('help and the documented table', () => {
  it('lists every command grouped by area, and every command is in the table', async () => {
    const r = await run(['help'], fx.env);
    expect(r.code).toBe(0);
    for (const c of COMMAND_TABLE) expect(r.out).toContain(c.usage);
    for (const area of ['health', 'store', 'activity', 'console', 'mcp', 'mail']) expect(r.out).toMatch(new RegExp(`^${area}$`, 'm'));
    const firstWords = new Set(COMMAND_TABLE.map(c => c.usage.split(' ')[0]));
    expect([...firstWords].sort()).toEqual([...COMMAND_NAMES].sort());
    expect(r.out).toBe(USAGE);
  });

  it('docs/cli.md lists exactly the commands of the table', () => {
    const doc = fs.readFileSync(path.join(__dirname, '../../docs/cli.md'), 'utf8');
    const rows = [...doc.matchAll(/^\| (\w+) \| `([^`]+)` \| ([^|]+) \| ([^|]+) \|$/gm)].map(m => ({ area: m[1], usage: m[2], source: m[4].trim() }));
    expect(rows.map(r => r.usage).sort()).toEqual(COMMAND_TABLE.map(c => c.usage).sort());
    for (const c of COMMAND_TABLE) expect(rows.find(r => r.usage === c.usage)).toEqual({ area: c.area, usage: c.usage, source: c.source });
  });

  it('no command is exit 2 with usage; an unknown one suggests the nearest', async () => {
    expect((await run([], fx.env)).code).toBe(2);
    const r = await run(['doctr'], fx.env);
    expect(r.code).toBe(2);
    expect(r.err).toContain('did you mean: doctor');
  });
});

describe('local commands on fixture databases, server down', () => {
  it('doctor --quick degrades: server unreachable is a warning, exit 0', async () => {
    const r = await run(['doctor', '--quick'], fx.env);
    expect(r.code).toBe(0);
    expect(r.out).toContain('Server not reachable');
    expect(r.out).toMatch(/OVERALL WARN/);
  });

  it('doctor reports a missing secret file and a bad seed as errors (exit 1)', async () => {
    const env = { ...fx.env, BITDEFENDER_PASSWORD: path.join(fx.secretsDir, 'MISSING'), BITDEFENDER_MFA_SEED: 'not-base32-0189!' };
    const r = await run(['doctor', '--quick', '--json'], env);
    expect(r.code).toBe(1);
    const j = JSON.parse(r.out);
    const ids = j.areas.flatMap((x: { findings: Array<{ id: string; severity: string }> }) => x.findings.filter(f => f.severity === 'error').map(f => f.id));
    expect(ids).toEqual(expect.arrayContaining(['secrets.path_missing', 'config.mfa_seed']));
    expect(r.out).not.toContain('not-base32-0189!');
  });

  it('config shows sources and hides secrets; the CA bundle stays a path', async () => {
    const r = await run(['config', '--json'], fx.env);
    expect(r.code).toBe(0);
    const vars = JSON.parse(r.out).variables as Array<{ name: string; source: string; value: string | null; hidden: boolean }>;
    const by = (n: string) => vars.find(x => x.name === n)!;
    expect(by('BITDEFENDER_MFA_SEED')).toMatchObject({ source: 'file', value: null, hidden: true });
    expect(by('BITDEFENDER_API_KEY')).toMatchObject({ source: 'file', value: null });
    expect(by('NODE_EXTRA_CA_CERTS').value).toBe(path.join(fx.secretsDir, 'ca.pem'));
    expect(by('BITDEFENDER_BASE_URL').value).toBe('https://gz.corp.example');
  });

  it('version reports build, SQLite and schema versions', async () => {
    const j = JSON.parse((await run(['version', '--json'], fx.env)).out);
    expect(j.node).toBe(process.version);
    expect(j.sqlite.cli).toMatch(/^3\./);
    expect(j.databases.find((d: { name: string }) => d.name === 'queue').user_version).toBe(2);
  });

  it('store lists every database with tables and rows', async () => {
    const j = JSON.parse((await run(['store', '--check', '--json'], fx.env)).out);
    const dash = j.databases.find((d: { name: string }) => d.name === 'dashboard');
    expect(dash.tables.file_requests).toBe(2);
    expect(dash.quick_check).toBe('ok');
    expect(j.quota.files_held).toBe(1);
    expect(j.databases.find((d: { name: string }) => d.name === 'activity').exists).toBe(false);
  });

  it('queue list / show read requests and jobs, never the file content', async () => {
    const l = await run(['queue', 'list'], fx.env);
    expect(l.out).toContain('WS-01');
    expect(l.out).toContain('file_retrieval/completed 1');
    const s = await run(['queue', 'show', 'aaaaaaaa', '--json'], fx.env);
    expect(s.code).toBe(0);
    const j = JSON.parse(s.out);
    expect(j.job.id).toBe('job-1');
    expect(j.job.content).toBeUndefined();
    expect(s.out).not.toContain('FILE CONTENT');
    expect((await run(['queue', 'show', 'zzzzzzzz'], fx.env)).code).toBe(1);
  });

  it('hosts, quarantine, actions, errors, mcp usage', async () => {
    const h = JSON.parse((await run(['hosts', '--search', 'srv', '--json'], fx.env)).out);
    expect(h.hosts.map((x: { name: string }) => x.name)).toEqual(['SRV-DB']);
    expect(h.lanes.find((l: { lane: string }) => l.lane === 'endpoints').rows_seen).toBe(2);
    expect((await run(['quarantine'], fx.env)).code).toBe(0);
    const a = JSON.parse((await run(['actions', '--json'], fx.env)).out);
    expect(a.actions[0]).toMatchObject({ id: 'act-1', status: 'pending', target: { incident: '0123456789abcdef01234567' } });
    expect(a.actions[0].params).toBeUndefined();
    expect((await run(['actions', '--status', 'nope'], fx.env)).code).toBe(2);
    const e = JSON.parse((await run(['errors', '--json'], fx.env)).out);
    expect(e.groups[0].count).toBe(3);
    const u = JSON.parse((await run(['mcp', 'usage', '--json'], fx.env)).out);
    expect(u.tools.map((t: { tool: string }) => t.tool).sort()).toEqual(['get_host', 'list_incidents']);
  });

  it('errors --follow prints, then stops on the signal', async () => {
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 150);
    const r = await run(['errors', '--follow'], fx.env, { signal: ac.signal, followIntervalMs: 20 });
    expect(r.code).toBe(0);
    expect(r.out).toContain('x3');
  });

  it('local-file commands refuse --url', async () => {
    const r = await run(['hosts', '--url', 'http://127.0.0.1:9'], fx.env);
    expect(r.code).toBe(2);
    expect(r.err).toContain('inside the container');
  });

  it('a live command with the server down exits 3 with the error on stderr and valid JSON on stdout', async () => {
    const r = await run(['console', 'status', '--json'], fx.env);
    expect(r.code).toBe(3);
    expect(r.err).toContain('not reachable');
    expect(JSON.parse(r.out).error).toContain('not reachable');
  });

  it('report is paste-safe: no configured host, account name, e-mail or URL', async () => {
    const r = await run(['report', '--quick'], fx.env);
    expect(r.code).toBe(0);
    for (const s of ['gz.corp.example', 'svc-bdhelper', 'mail.corp.example', 'alice', 'WS-01', 'evil.exe', 'https://']) expect(r.out).not.toContain(s);
    expect(r.out).toContain('<url <host:console>>');
  });
});

describe('live commands through a mock server', () => {
  it('console status merges health, dashboard health and the diagnose state', async () => {
    const r = await run(['console', 'status'], live());
    expect(r.code).toBe(1); // session not connected, critical state finding
    expect(r.out).toContain('Login rejected');
    const seen = srv.seen.find(s => s.url === '/api/diagnose/state')!;
    expect(seen.headers['x-diagnose-token']).toBe(SECRETS.diagnose);
    expect(seen.headers['x-authentik-username']).toBeUndefined();
  });

  it('console ping is ok', async () => {
    expect((await run(['console', 'ping'], live())).code).toBe(0);
  });

  it('console rpc sends allowlisted reads and refuses anything else without contacting the server', async () => {
    const ok = await run(['console', 'rpc', 'ProtectedEntitiesEPS.readRecordsNirvana', '{"page":1}', '--service', 'CEPS'], live());
    expect(ok.code).toBe(0);
    expect(JSON.parse(srv.seen.filter(s => s.url === '/api/diagnose/rpc').at(-1)!.body)).toMatchObject({ service: 'CEPS', action: 'ProtectedEntitiesEPS', method: 'readRecordsNirvana', data: { page: 1 }, ensureSession: false });
    const before = srv.seen.length;
    for (const m of ['DetectionRules.createRecords', 'Incidents.changeStatus', 'Endpoints.isolate']) {
      const r = await run(['console', 'rpc', m], live());
      expect(r.code).toBe(1);
      expect(r.err).toContain('read-only allowlist');
    }
    expect(srv.seen.length).toBe(before);
  });

  it('diagnose skips the login and the shell by default', async () => {
    const r = await run(['diagnose', '--stage', 'product_info,login'], live());
    expect(r.code).toBe(1);
    const url = new URL(srv.seen.filter(s => s.url.startsWith('/api/diagnose?')).at(-1)!.url, 'http://x');
    expect(url.searchParams.get('login')).toBe('false');
    expect(url.searchParams.get('only')).toBe('product_info,login');
    expect(url.searchParams.get('shell')).toBeNull();
    expect((await run(['diagnose', '--shell'], live())).code).toBe(2);
    const neg = await run(['diagnose', '--login=false'], live());
    expect(neg.code).toBe(2);
    expect(neg.err).toContain('takes no value');
    expect((await run(['diagnose', '--stage', 'nope'], live())).code).toBe(2);
  });

  it('mail test posts the recipient', async () => {
    const r = await run(['mail', 'test', '--to', 'ops@example.org'], live());
    expect(r.code).toBe(0);
    expect(JSON.parse(srv.seen.filter(s => s.url === '/dashboard/api/mail/test').at(-1)!.body)).toEqual({ to: 'ops@example.org' });
    expect((await run(['mail', 'test'], live())).code).toBe(2);
  });

  it('doctor with the server up reads its health', async () => {
    const r = await run(['doctor', '--json'], live());
    const server = JSON.parse(r.out).areas.find((x: { area: string }) => x.area === 'server').findings;
    expect(server.map((f: { id: string }) => f.id)).toEqual(expect.arrayContaining(['server.health', 'server.dashboard', 'state.auth_failing']));
    expect(r.code).toBe(1);
  });
});

describe('mcp and tokens', () => {
  const ISS = 'https://auth.example.test/application/o/bdhelper-mcp/';
  const AUD = 'https://bdhelper.example.test/mcp';
  let keys: ReturnType<typeof createLocalJWKSet>;
  let good: string;
  let wrongAud: string;
  const mcpEnv = (): NodeJS.ProcessEnv => ({ ...live(), MCP_ENABLED: 'true', MCP_RESOURCE_URL: AUD, MCP_ISSUER: ISS, MCP_JWKS_URL: 'https://auth.example.test/jwks/', DASHBOARD_ADMIN_GROUP: 'edr-admins' });

  beforeAll(async () => {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', alg: 'RS256' };
    keys = createLocalJWKSet({ keys: [jwk] });
    const sign = (aud: string) => new SignJWT({ scope: 'openid bdhelper-mcp', azp: 'client', preferred_username: 'alice', groups: ['soc'] })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' }).setIssuer(ISS).setAudience(aud).setSubject('u1').setIssuedAt().setExpirationTime('10m').sign(privateKey);
    good = await sign(AUD);
    wrongAud = await sign('https://other.example/mcp');
  });

  it('token explain accepts a good token and never echoes it', async () => {
    const r = await run(['token', 'explain', '-'], mcpEnv(), { keys, readStdin: async () => `Bearer ${good}\n` });
    expect(r.code).toBe(0);
    expect(r.out).toContain('ACCEPTED');
    expect(r.out).not.toContain(good);
    expect(r.out).not.toContain(good.split('.')[2]);
  });

  it('token explain says why a token is refused', async () => {
    const r = await run(['token', 'explain', '-', '--json'], mcpEnv(), { keys, readStdin: async () => wrongAud });
    expect(r.code).toBe(1);
    const j = JSON.parse(r.out);
    expect(j.status).toBe(401);
    expect(j.reason).toContain('aud mismatch');
    expect(r.out).not.toContain(wrongAud);
  });

  it('a token on the command line is refused and not echoed', async () => {
    const r = await run(['token', 'explain', good], mcpEnv(), { keys });
    expect(r.code).toBe(2);
    expect(r.err + r.out).not.toContain(good);
  });

  it('mcp list builds the registry in process and marks write tools as refused', async () => {
    const j = JSON.parse((await run(['mcp', 'list', '--json'], { ...mcpEnv(), MCP_WRITE_ACTIONS_ENABLED: 'true' })).out);
    const t = (n: string) => j.tools.find((x: { name: string }) => x.name === n);
    expect(t('list_incidents').cli_call).toBe('allowed');
    expect(t('propose_incident_note').cli_call).toBe('refused');
    expect(j.prompts.length).toBeGreaterThan(0);
  });

  it('mcp call refuses write-back tools without contacting the server', async () => {
    const before = srv.seen.length;
    for (const tool of ['propose_incident_note', 'propose_response_action', 'run_live_query']) {
      const r = await run(['mcp', 'call', tool, '{}'], mcpEnv(), { readStdin: async () => good });
      expect(r.code).toBe(1);
      expect(r.err).toContain('refused by the CLI');
    }
    expect(srv.seen.length).toBe(before);
  });

  it('mcp call sends a read tool to /mcp with the bearer and the resource host', async () => {
    const r = await run(['mcp', 'call', 'list_hosts', '{"limit":1}', '--token-file', '-'], mcpEnv(), { readStdin: async () => good });
    expect(r.code).toBe(0);
    const req = srv.seen.filter(s => s.url === '/mcp').at(-1)!;
    expect(req.headers.authorization).toBe(`Bearer ${good}`);
    expect(req.headers.host).toBe('bdhelper.example.test');
    expect(JSON.parse(req.body).params).toMatchObject({ name: 'list_hosts', arguments: { limit: 1 } });
    expect(r.out).not.toContain(good);
  });
});

describe('free-text secrets', () => {
  it('Bearer, Cookie headers, quoted assignments and PEM blocks from a server answer never reach any stream', async () => {
    const bearer = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXZhbHVl';
    const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----';
    const s2 = await mockServer({
      'GET /api/health': () => ({ status: 500, body: { error: `upstream said Authorization: Bearer ${bearer}; Cookie: sid=zz9988776655 password="pa55word!" ${pem}` } }),
    });
    try {
      for (const mode of [[], ['--json']]) {
        const r = await run(['console', 'status', ...mode], { ...fx.env, PORT: String(s2.port) });
        expect(r.code).toBe(1);
        const all = r.out + r.err;
        for (const v of [bearer, 'zz9988776655', 'pa55word!', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC']) expect(all).not.toContain(v);
        if (mode.length) expect(() => JSON.parse(r.out)).not.toThrow();
      }
    } finally { await s2.close(); }
  });

  it('a CA variable holding certificate text is hidden and flagged', async () => {
    const env = { ...fx.env, NODE_EXTRA_CA_CERTS: '-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ0\n-----END CERTIFICATE-----' };
    const c = await run(['config', '--json'], env);
    expect(c.out).not.toContain('MIIBszCCAVmgAwIBAgIUQ0');
    const d = await run(['doctor', '--quick', '--json'], env);
    expect(d.out).not.toContain('MIIBszCCAVmgAwIBAgIUQ0');
    expect(d.out).toContain('config.ca_inline');
  });
});

describe('safety', () => {
  const ALL: string[][] = [
    ['help'], ['doctor'], ['doctor', '--quick'], ['config', '--all'], ['version'], ['store'], ['queue', 'list'], ['queue', 'show', 'aaaaaaaa'], ['queue', 'show', 'bbbbbbbb'],
    ['hosts'], ['quarantine'], ['actions'], ['errors'], ['mcp', 'usage'], ['mcp', 'list'], ['report'], ['console', 'status'], ['console', 'ping'],
    ['console', 'rpc', 'Tasks.readRecords'], ['diagnose'], ['mail', 'test', '--to', 'ops@example.org'], ['token', 'explain', '-'], ['mcp', 'call', 'list_hosts', '--token-file', '-'],
  ];

  it('no seeded secret appears in any output, plain or --json', async () => {
    const env = { ...live(), MCP_ENABLED: 'true', MCP_RESOURCE_URL: 'https://bdhelper.example.test/mcp', MCP_ISSUER: 'https://i.example/', MCP_JWKS_URL: 'https://i.example/jwks/' };
    const found: Array<{ argv: string; leaked: string[] }> = [];
    for (const argv of ALL) {
      for (const mode of [[], ['--json']]) {
        const r: RunResult = await run([...argv, ...mode], env, { readStdin: async () => `x.${SECRETS.password}.y` });
        const leaked = leaks(r.out + r.err);
        if (leaked.length) found.push({ argv: [...argv, ...mode].join(' '), leaked });
        if (mode.length && r.out.trim()) expect(() => r.out.trim().split('\n').length && JSON.parse(r.out)).not.toThrow();
      }
    }
    expect(found).toEqual([]);
  });

  it('never changes a database file (no write, no new -wal/-shm)', async () => {
    const dir = fx.env.DATA_DIR!;
    const before = snapshot(dir);
    for (const argv of ALL.filter(a => a[0] !== 'console' && a[0] !== 'diagnose' && a[0] !== 'mail')) await run([...argv, '--json'], fx.env, { readStdin: async () => 'a.b.c' });
    await run(['store', '--check'], fx.env);
    expect(snapshot(dir)).toEqual(before);
  });

  it('creates no -wal / -shm next to a database no process holds open, and reads a held one in place', async () => {
    const f2 = await makeFixture();
    try {
      const dir = f2.env.DATA_DIR!;
      const idle = snapshot(dir);
      expect(Object.keys(idle).filter(n => /-(wal|shm)$/.test(n))).toEqual([]);
      expect((await run(['store', '--check'], f2.env)).code).toBe(0);
      expect((await run(['queue', 'list'], f2.env)).code).toBe(0);
      expect(snapshot(dir)).toEqual(idle);
      // A writer holding queue.db open in WAL mode (as the server does): the CLI sees its committed rows
      const { DatabaseSync } = await import('node:sqlite');
      const w = new DatabaseSync(path.join(dir, 'queue.db'));
      w.exec("PRAGMA journal_mode = WAL; UPDATE jobs SET status = 'failed'");
      try {
        const j = JSON.parse((await run(['store', '--json'], f2.env)).out);
        expect(j.databases.find((d: { name: string }) => d.name === 'queue').journal_mode).toBe('wal');
      } finally { w.close(); }
    } finally { f2.cleanup(); }
  });

  it('the entry point has no import side effects: help exits by itself, no file appears', () => {
    const tmp = fs.mkdtempSync(path.join(fx.dir, 'cwd-'));
    const root = path.join(__dirname, '../..');
    const r = spawnSync(path.join(root, 'node_modules/.bin/tsx'), [path.join(root, 'src/cli/index.ts'), 'doctor', '--quick'], {
      cwd: tmp, env: { PATH: process.env.PATH, DATA_DIR: path.join(tmp, 'data'), PORT: '1', NODE_ENV: 'production' }, encoding: 'utf8', timeout: 30_000,
    });
    expect(r.status).toBe(1); // DATA_DIR missing is an error finding
    expect(r.stdout).toContain('bdhelper doctor');
    expect(fs.readdirSync(tmp)).toEqual([]);
  });
});
