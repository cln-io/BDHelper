/** The MCP briefing endpoints (/dashboard/api/mcp/skills*): replies, formats, URL sources and base-URL sanitising. */
import express from 'express';
import request from 'supertest';
import { parse as parseYaml } from 'yaml';
import { authentikEndpoints, createMcpSkillsRouter, requestBaseUrl } from '../../src/dashboard/mcp-skills-routes';
import { PAGE_ROUTE } from '../../src/dashboard/index';
import { readMcpConfig } from '../../src/mcp/config';
import { TOOLS as ALL_TOOLS, toolsFor } from '../../src/mcp/server';

// Live Search is off by default: its tools are not listed
const TOOLS = toolsFor(ALL_TOOLS, false);
import { SKILLS_FORMATS } from '../../src/mcp/skills-formats';
import { resetMcpReferenceCacheForTests } from '../../src/mcp/skills-doc';

const CONFIGURED = readMcpConfig({
  MCP_ENABLED: 'true',
  MCP_RESOURCE_URL: 'https://bdhelper.example.test/mcp',
  MCP_ISSUER: 'https://auth.example.test/application/o/bdhelper-mcp/',
  MCP_JWKS_URL: 'https://auth.example.test/application/o/bdhelper-mcp/jwks/',
});
const UNSET = readMcpConfig({});

function app(cfg = CONFIGURED, fallbackOrigin: () => string | null = () => null): express.Application {
  const a = express();
  a.use('/dashboard/api/mcp', createMcpSkillsRouter({ mcpConfig: cfg, fallbackOrigin, port: 3000 }));
  return a;
}

/** A fake request carrying only what requestBaseUrl reads. */
function req(headers: Record<string, string | string[]>, protocol = 'http'): express.Request {
  return { headers, protocol } as unknown as express.Request;
}

describe('requestBaseUrl: only a plain http(s) origin, never a hostile header', () => {
  test('forwarded proto / host (first value) behind the proxy, else Host', () => {
    expect(requestBaseUrl(req({ 'x-forwarded-proto': 'https', 'x-forwarded-host': 'bdhelper.example.test' }))).toBe('https://bdhelper.example.test');
    expect(requestBaseUrl(req({ 'x-forwarded-proto': 'https, http', 'x-forwarded-host': 'bdhelper.example.test, internal:3000' }))).toBe('https://bdhelper.example.test');
    expect(requestBaseUrl(req({ host: 'localhost:3000' }))).toBe('http://localhost:3000');
    expect(requestBaseUrl(req({ host: '[::1]:3000' }))).toBe('http://[::1]:3000');
    expect(requestBaseUrl(req({ host: 'BDHELPER.example.test:8443' }, 'https'))).toBe('https://bdhelper.example.test:8443');
  });

  test.each([
    ['a path', 'bdhelper.example.test/evil'],
    ['userinfo', 'user@evil.example.test'],
    ['markup', '<script>alert(1)</script>'],
    ['a quote', 'bdhelper.example.test"onload'],
    ['spaces', 'bdhelper.example.test evil'],
    ['a scheme', 'javascript:alert(1)'],
    ['a query', 'bdhelper.example.test?x=1'],
    ['empty', ''],
    ['too long', `${'a'.repeat(300)}.example.test`],
  ])('falls back on %s in the Host', (_why, host) => {
    expect(requestBaseUrl(req({ 'x-forwarded-host': host }), 'http://fallback.example.test')).toBe('http://fallback.example.test');
  });

  test('an unknown scheme falls back; nothing else is echoed', () => {
    expect(requestBaseUrl(req({ 'x-forwarded-proto': 'gopher', 'x-forwarded-host': 'bdhelper.example.test' }), 'http://fallback.example.test')).toBe('http://fallback.example.test');
    expect(requestBaseUrl(req({}), 'http://fallback.example.test')).toBe('http://fallback.example.test');
  });

  test('authentikEndpoints: global endpoints from a per-provider issuer, else placeholders', () => {
    expect(authentikEndpoints('https://auth.example.test/application/o/bdhelper-mcp/')).toEqual({
      authorizationUrl: 'https://auth.example.test/application/o/authorize/', tokenUrl: 'https://auth.example.test/application/o/token/',
    });
    expect(authentikEndpoints('')).toEqual({ authorizationUrl: 'https://<authentik-host>/application/o/authorize/', tokenUrl: 'https://<authentik-host>/application/o/token/' });
    expect(authentikEndpoints('https://auth.example.test/some/other/path')).toEqual(authentikEndpoints(''));
  });
});

describe('GET /dashboard/api/mcp/skills*', () => {
  afterEach(() => resetMcpReferenceCacheForTests());

  test('skills.md: the document, with URLs from MCP_RESOURCE_URL whatever the request says', async () => {
    const res = await request(app()).get('/dashboard/api/mcp/skills.md').set('X-Forwarded-Host', 'evil.example.test').set('X-Forwarded-Proto', 'https');
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toBe('text/markdown; charset=utf-8');
    expect(res.headers['content-disposition']).toBe('inline; filename="BDHELPER-SKILLS.md"');
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.text).toContain('MCP endpoint: `https://bdhelper.example.test/mcp`');
    expect(res.text).not.toContain('evil.example.test');
    for (const t of TOOLS) expect(res.text).toContain(`#### \`${t.name}\``);
    expect(res.text).toContain('Authentik provider (scope `bdhelper-mcp`)');
    // MCP_REQUIRED_SCOPE is what the document names (none = no scope sentence)
    const custom = await request(app({ ...CONFIGURED, requiredScope: 'soc-mcp' })).get('/dashboard/api/mcp/skills.md');
    expect(custom.text).toContain('(scope `soc-mcp`)');
    const none = await request(app({ ...CONFIGURED, requiredScope: '' })).get('/dashboard/api/mcp/skills.md');
    expect(none.text).not.toContain('(scope `');
  });

  test('skills (JSON): document, counts, URL source, enabled flag and the formats list', async () => {
    const res = await request(app()).get('/dashboard/api/mcp/skills');
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      tools: TOOLS.length, prompts: 4, referenceAvailable: true, mcpUrl: 'https://bdhelper.example.test/mcp', mcpUrlSource: 'config', mcpEnabled: true,
      dashboardUrl: 'https://bdhelper.example.test/dashboard',
    });
    expect(res.body.bytes).toBe(Buffer.byteLength(res.body.markdown));
    expect(res.body.formats).toEqual(JSON.parse(JSON.stringify(SKILLS_FORMATS)));
  });

  test('without MCP_RESOURCE_URL: MAIL_BASE_URL, else the sanitised request origin', async () => {
    const viaMail = await request(app(UNSET, () => 'https://mail-base.example.test/')).get('/dashboard/api/mcp/skills').set('Host', 'other.example.test');
    expect(viaMail.body).toMatchObject({ mcpUrl: 'https://mail-base.example.test/mcp', mcpUrlSource: 'request', mcpEnabled: false });
    const viaReq = await request(app(UNSET)).get('/dashboard/api/mcp/skills').set('X-Forwarded-Proto', 'https').set('X-Forwarded-Host', 'bdhelper.example.test');
    expect(viaReq.body.mcpUrl).toBe('https://bdhelper.example.test/mcp');
    const hostile = await request(app(UNSET)).get('/dashboard/api/mcp/skills').set('X-Forwarded-Host', 'evil.example.test/<x>');
    expect(hostile.body.mcpUrl).toBe('http://localhost:3000/mcp');
    expect(hostile.body.markdown).not.toContain('evil');
  });

  test('download: every format as an attachment with its own type; one [mcp-skills] line each', async () => {
    const lines: string[] = [];
    const log = jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { lines.push(a.join(' ')); });
    try {
      for (const f of SKILLS_FORMATS) {
        const res = await request(app()).get(`/dashboard/api/mcp/skills/download?format=${f.key}`).buffer(true).parse((r, cb) => {
          const chunks: Buffer[] = [];
          r.on('data', (c: Buffer) => chunks.push(c));
          r.on('end', () => cb(null, Buffer.concat(chunks)));
        });
        expect(res.status).toBe(200);
        expect(res.headers['content-type']).toBe(f.contentType);
        expect(res.headers['content-disposition']).toBe(`attachment; filename="${f.filename}"`);
        const body = res.body as Buffer;
        expect(Number(res.headers['content-length'])).toBe(body.length);
        if (f.key === 'librechat-yaml') {
          const y = parseYaml(body.toString('utf8'));
          expect(y.mcpServers.bdhelper.oauth.authorization_url).toBe('https://auth.example.test/application/o/authorize/');
          expect(y.mcpServers.bdhelper.oauth.client_id).toBe('https://bdhelper.example.test/mcp');
          expect(y.mcpServers.bdhelper.oauth.scope).toBe('openid email profile offline_access bdhelper-mcp');
        }
        if (f.contentType === 'application/zip') expect(body.subarray(0, 4).toString('hex')).toBe('504b0304');
      }
    } finally {
      log.mockRestore();
    }
    expect(lines.filter(l => l.startsWith('[mcp-skills] ')).length).toBe(SKILLS_FORMATS.length);
  });

  test('download: an unknown or missing format answers 400 with the valid keys, logged', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      for (const q of ['?format=exe', '', '?format=claude-desktop']) {
        const res = await request(app()).get(`/dashboard/api/mcp/skills/download${q}`);
        expect(res.status).toBe(400);
        expect(res.body).toEqual({ error: 'unknown or missing format', formats: SKILLS_FORMATS.map(f => f.key) });
      }
      expect(warn.mock.calls.map(a => a.join(' ')).filter(l => l.startsWith('[mcp-skills] download refused'))).toHaveLength(3);
    } finally {
      warn.mockRestore();
    }
  });

  test('dashboard gates: a cross-site request is refused; a user outside DASHBOARD_USER_GROUP is refused', async () => {
    expect((await request(app()).get('/dashboard/api/mcp/skills').set('Sec-Fetch-Site', 'cross-site')).status).toBe(403);
    const env = { ...process.env };
    process.env.DASHBOARD_USER_GROUP = 'edr-analysts';
    try {
      const out = await request(app()).get('/dashboard/api/mcp/skills').set('X-Authentik-Username', 'jdoe').set('X-Authentik-Groups', 'someone-else');
      expect(out.status).toBe(403);
      const ok = await request(app()).get('/dashboard/api/mcp/skills.md').set('X-Authentik-Username', 'jdoe').set('X-Authentik-Groups', 'edr-analysts');
      expect(ok.status).toBe(200);
    } finally {
      process.env = env;
    }
  });

  test('a registry that cannot be read still answers 200, marked', async () => {
    resetMcpReferenceCacheForTests(async () => { throw new Error('lists unreadable'); });
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      const res = await request(app()).get('/dashboard/api/mcp/skills');
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({ referenceAvailable: false, tools: 0 });
      expect(res.body.markdown).toContain('REFERENCE UNAVAILABLE');
    } finally {
      warn.mockRestore();
    }
  });

  test('the page path /dashboard/status/mcp is a dashboard view', () => {
    expect(PAGE_ROUTE.test('/dashboard/status/mcp')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/status/mcp/')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/status/mcpx')).toBe(false);
  });
});
