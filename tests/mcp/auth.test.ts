/**
 * MCP endpoint gate: bearer token checks (each refusal with its reason on the console), metadata documents,
 * transport hardening (method, Host, Origin, rate limit), forged forward-auth headers, LiteLLM relay, config states,
 * and both protocol eras (2025 `initialize` handshake served statelessly, 2026-07-28 per-request envelope).
 */
import { z } from 'zod';
import request from 'supertest';
import { SignJWT } from 'jose';
import {
  startJwks, baseEnv, makeApp, mint, post, legacyInit, modern, rpcBody, toolJson, accessClaims, unsignedToken,
  HOST, RESOURCE, ISSUER, METADATA_URL, LEGACY_VERSION, type Keys,
} from './helpers';
import { TOOLS } from '../../src/mcp/server';
import { defineTool } from '../../src/mcp/registry';
import express from 'express';
import { stripMcpHeaders, registerMcp, isMcpPath, skipsGlobalBodyParser } from '../../src/mcp/index';
import { readMcpConfig } from '../../src/mcp/config';
import { errorResponseLogger } from '../../src/server/error-log';

let keys: Keys;
let lines: string[];
const spies: jest.SpyInstance[] = [];

beforeAll(async () => { keys = await startJwks(); });
afterAll(() => { keys.server.close(); });
beforeEach(() => {
  lines = [];
  for (const m of ['log', 'warn', 'error'] as const) {
    spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); }));
  }
  delete process.env.DASHBOARD_USER_GROUP;
  delete process.env.DASHBOARD_ADMIN_GROUP;
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

const mcpLines = () => lines.filter(l => l.startsWith('[mcp]'));
const refusals = () => mcpLines().filter(l => /^\[mcp\] (4\d\d|5\d\d) /.test(l));

const whoami = defineTool({
  name: 'whoami', title: 'Who am I', description: 'test: the identity the call runs as', input: z.object({}), readOnly: true, role: 'user',
  handler: async ctx => ({ username: ctx.user.username, email: ctx.user.email, groups: ctx.user.groups, uid: ctx.user.uid, isAdmin: ctx.isAdmin }),
});
const adminOnly = defineTool({
  name: 'admin_thing', title: 'Admin thing', description: 'test: admin only', input: z.object({}), readOnly: true, role: 'admin',
  handler: async () => ({ done: true }),
});
const TEST_TOOLS = [...TOOLS, whoami, adminOnly];

function call(app: any, token: string | null, name: string, args: Record<string, unknown> = {}, headers: Record<string, string> = {}) {
  return post(app, { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name, arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION, ...headers });
}

/** Asserts exactly one refusal line, with the reason; the token never appears anywhere. */
function expectOneRefusal(status: number, reason: RegExp | string, token?: string): void {
  const r = refusals();
  expect(r).toHaveLength(1);
  expect(r[0].startsWith(`[mcp] ${status} `)).toBe(true);
  if (typeof reason === 'string') expect(r[0]).toContain(reason); else expect(r[0]).toMatch(reason);
  if (token) for (const l of lines) expect(l).not.toContain(token);
  // the HTTP error logger prints no second line for it
  expect(lines.filter(l => l.startsWith('[http]'))).toHaveLength(0);
}

describe('valid tokens and both protocol eras', () => {
  test('legacy initialize handshake, tools/list and tools/call (RS256)', async () => {
    const { app } = makeApp(baseEnv(keys), {}, TEST_TOOLS);
    const token = await mint(keys.rsa);
    const init = await post(app, legacyInit(), token);
    expect(init.status).toBe(200);
    const initMsg = rpcBody(init);
    expect(initMsg.result.protocolVersion).toBe(LEGACY_VERSION);
    expect(initMsg.result.serverInfo.name).toBe('bdhelper');
    expect(initMsg.result.instructions).toContain('get_documentation');
    expect(init.headers['x-accel-buffering']).toBe('no');
    const notif = await post(app, { jsonrpc: '2.0', method: 'notifications/initialized' }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
    expect(notif.status).toBe(202);
    const list = await post(app, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
    expect(list.status).toBe(200);
    const tools = rpcBody(list).result.tools;
    // Live Search off by default: its three tools are not registered
    expect(tools.map((t: any) => t.name).slice(0, 20)).toEqual(['list_incidents', 'investigate_incident', 'get_incident', 'find_incidents_by_indicator', 'check_blocklist', 'summarize_incidents', 'search_events', 'get_host_timeline', 'list_hosts', 'get_host', 'get_policy', 'list_tags', 'list_activity', 'list_tasks', 'list_quarantine', 'list_detection_rules', 'get_detection_rule', 'list_risks', 'get_status', 'get_documentation']);
    for (const t of tools.filter((x: any) => TOOLS.some(d => d.name === x.name))) {
      expect(t.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false, idempotentHint: true });
    }
    const res = await call(app, token, 'whoami');
    expect(res.status).toBe(200);
    expect(toolJson(rpcBody(res))).toMatchObject({ username: 'alice', email: 'alice@example.com', uid: 'u-123', isAdmin: false });
    expect(mcpLines().some(l => /^\[mcp\] tools\/call whoami -> 200 ok \d+ ms user alice$/.test(l))).toBe(true);
    expect(refusals()).toHaveLength(0);
    for (const l of lines) expect(l).not.toContain(token);
  });

  test('2026-07-28 per-request envelope: tools/list and tools/call (ES256)', async () => {
    const { app } = makeApp(baseEnv(keys), {}, TEST_TOOLS);
    const token = await mint(keys.ec);
    const l = modern('tools/list');
    const list = await post(app, l.body, token, l.headers);
    expect(list.status).toBe(200);
    expect(rpcBody(list).result.tools.length).toBe(TEST_TOOLS.length - 6); // Live Search (3), write proposals (2) and response actions (1) are off
    expect(rpcBody(list).result.tools.map((t: any) => t.name)).not.toContain('run_live_query');
    const c = modern('tools/call', { name: 'whoami', arguments: {} });
    const res = await post(app, c.body, token, c.headers);
    expect(res.status).toBe(200);
    expect(toolJson(rpcBody(res)).username).toBe('alice');
    const r = modern('resources/read', { uri: 'bdhelper://docs/presence' });
    const doc = await post(app, r.body, token, r.headers);
    expect(rpcBody(doc).result.contents[0].text).toContain('Presence pattern');
  });
});

describe('refusals: status, WWW-Authenticate, one console line with the reason', () => {
  const challenge = `Bearer resource_metadata="${METADATA_URL}", scope="bdhelper-mcp"`;

  test('no token: 401 with the exact challenge', async () => {
    const { app } = makeApp(baseEnv(keys));
    const res = await post(app, legacyInit(), null);
    expect(res.status).toBe(401);
    expect(res.headers['www-authenticate']).toBe(challenge);
    expectOneRefusal(401, 'no bearer token');
  });

  test('not a Bearer scheme', async () => {
    const { app } = makeApp(baseEnv(keys));
    const res = await post(app, legacyInit(), null, { Authorization: 'Basic YWxpY2U6eA==' });
    expect(res.status).toBe(401);
    expectOneRefusal(401, 'not a Bearer token');
  });

  const cases: Array<[string, () => Promise<string>, number, RegExp | string, string]> = [
    ['wrong issuer', () => mint(keys.rsa, accessClaims({ iss: 'https://auth.example.test/application/o/website/' })), 401, 'issuer mismatch: got "https://auth.example.test/application/o/website/" expected "https://auth.example.test/application/o/bdhelper-mcp/"', 'invalid_token'],
    ['issuer without the trailing slash', () => mint(keys.rsa, accessClaims({ iss: ISSUER.replace(/\/$/, '') })), 401, 'trailing slash differs', 'invalid_token'],
    ['wrong audience', () => mint(keys.rsa, accessClaims({ aud: 'some-other-client' })), 401, 'aud mismatch: got ["some-other-client"]', 'invalid_token'],
    ['HS256 signed with a secret', () => new SignJWT(accessClaims()).setProtectedHeader({ alg: 'HS256' }).setExpirationTime('5m').sign(new TextEncoder().encode('client-secret-of-the-provider-xx')), 401, 'alg HS256 not allowed', 'invalid_token'],
    ['alg none', async () => unsignedToken(accessClaims()), 401, 'alg none not allowed', 'invalid_token'],
    ['unknown kid', () => mint(keys.other), 401, 'kid "unknown-9" not in JWKS', 'invalid_token'],
    ['a known kid with another key', () => mint({ privateKey: keys.other.privateKey, kid: 'rsa-1' }), 401, 'signature verification failed', 'invalid_token'],
    ['expired', () => mint(keys.rsa, accessClaims({ exp: Math.floor(Date.now() / 1000) - 120 })), 401, /expired 1[12]\ds ago/, 'invalid_token'],
    ['nbf in the future', () => mint(keys.rsa, accessClaims(), { nbfSec: 600 }), 401, /not yet valid: nbf is \d+s in the future/, 'invalid_token'],
    ['ID-token shape (no scope, no azp)', () => mint(keys.rsa, accessClaims({ scope: undefined, azp: undefined })), 401, 'not an access token', 'invalid_token'],
    ['opaque token', async () => 'abcdef0123456789', 401, 'not a compact JWS', 'invalid_token'],
    ['missing scope', () => mint(keys.rsa, accessClaims({ scope: 'openid email profile' })), 403, 'missing scope bdhelper-mcp', 'insufficient_scope'],
  ];
  test.each(cases)('%s', async (_name, token, status, reason, error) => {
    const { app } = makeApp(baseEnv(keys));
    const t = await token();
    const res = await post(app, legacyInit(), t);
    expect(res.status).toBe(status);
    expect(res.headers['www-authenticate']).toBe(`${challenge}, error="${error}"`);
    expect(res.body.error).toBe(error);
    expectOneRefusal(status, reason, t);
  });

  test('the refusal names the user when the token says who', async () => {
    const { app } = makeApp(baseEnv(keys));
    await post(app, legacyInit(), await mint(keys.rsa, accessClaims({ aud: 'x' })));
    expect(refusals()[0]).toContain('(user alice)');
  });

  test('JWKS unreachable: 503, logged', async () => {
    const { app } = makeApp(baseEnv(keys, { MCP_JWKS_URL: 'http://127.0.0.1:1/jwks/' }));
    const res = await post(app, legacyInit(), await mint(keys.rsa));
    expect(res.status).toBe(503);
    expect(res.headers['retry-after']).toBe('30');
    expectOneRefusal(503, 'JWKS unreachable at http://127.0.0.1:1/jwks/');
  });

  test('required scope off (MCP_REQUIRED_SCOPE empty): no scope in the challenge, any scope accepted', async () => {
    const { app } = makeApp(baseEnv(keys, { MCP_REQUIRED_SCOPE: '' }));
    const none = await post(app, legacyInit(), null);
    expect(none.headers['www-authenticate']).toBe(`Bearer resource_metadata="${METADATA_URL}"`);
    const ok = await post(app, legacyInit(), await mint(keys.rsa, accessClaims({ scope: 'openid' })));
    expect(ok.status).toBe(200);
  });
});

describe('groups', () => {
  test('MCP_USER_GROUP narrows; admins always pass', async () => {
    const { app } = makeApp(baseEnv(keys, { MCP_USER_GROUP: 'mcp-users' }), {}, TEST_TOOLS);
    const res = await post(app, legacyInit(), await mint(keys.rsa));
    expect(res.status).toBe(403);
    expect(res.headers['www-authenticate']).toBeUndefined();
    expectOneRefusal(403, 'user not in group mcp-users (MCP_USER_GROUP) (user alice)');
    lines.length = 0;
    const member = await post(app, legacyInit(), await mint(keys.rsa, accessClaims({ groups: ['mcp-users'] })));
    expect(member.status).toBe(200);
    const admin = await call(app, await mint(keys.rsa, accessClaims({ groups: ['edr-admins'] })), 'whoami');
    expect(admin.status).toBe(200);
    expect(toolJson(rpcBody(admin)).isAdmin).toBe(true);
  });

  test('DASHBOARD_USER_GROUP applies too (both must hold)', async () => {
    process.env.DASHBOARD_USER_GROUP = 'edr-analysts';
    const { app } = makeApp(baseEnv(keys, { MCP_USER_GROUP: 'mcp-users' }));
    expect((await post(app, legacyInit(), await mint(keys.rsa, accessClaims({ groups: ['mcp-users'] })))).status).toBe(403);
    expect(refusals()[0]).toContain('user not in group edr-analysts (DASHBOARD_USER_GROUP)');
    expect((await post(app, legacyInit(), await mint(keys.rsa, accessClaims({ groups: ['mcp-users', 'edr-analysts'] })))).status).toBe(200);
  });

  test('an admin-only tool is refused for a user (isError, line, audit) and runs for an admin', async () => {
    const audit = jest.fn(async () => undefined);
    const { app } = makeApp(baseEnv(keys), { audit }, TEST_TOOLS);
    const res = await call(app, await mint(keys.rsa), 'admin_thing');
    expect(res.status).toBe(200);
    const msg = rpcBody(res);
    expect(msg.result.isError).toBe(true);
    expect(toolJson(msg)).toMatchObject({ error: 'forbidden', retryable: false });
    expect(mcpLines().some(l => l.includes('tool admin_thing refused: admin only (user alice)'))).toBe(true);
    expect(audit).toHaveBeenCalledWith(expect.stringMatching(/^mcp:[0-9a-f-]{36}$/), 'mcp_tool_call', 'alice', expect.objectContaining({ tool: 'admin_thing', via: 'mcp', outcome: 'refused' }));
    const ok = await call(app, await mint(keys.rsa, accessClaims({ groups: ['edr-admins'] })), 'admin_thing');
    expect(toolJson(rpcBody(ok))).toEqual({ done: true });
  });
});

describe('forward-auth headers are never trusted', () => {
  const forged = { 'X-Authentik-Username': 'mallory', 'X-Authentik-Groups': 'edr-admins', 'X-Authentik-Email': 'mallory@example.com', 'X-Authentik-Uid': 'm-1', 'X-Authentik-Name': 'Mallory' };

  test('forged headers without a token: 401, the forged name appears nowhere', async () => {
    const { app } = makeApp(baseEnv(keys), {}, TEST_TOOLS);
    const res = await call(app, null, 'whoami', {}, forged);
    expect(res.status).toBe(401);
    expectOneRefusal(401, 'no bearer token');
    for (const l of lines) expect(l).not.toContain('mallory');
  });

  test('forged headers with a valid token: the identity is the token\'s only', async () => {
    const { app } = makeApp(baseEnv(keys), {}, TEST_TOOLS);
    const res = await call(app, await mint(keys.rsa), 'whoami', {}, forged);
    expect(res.status).toBe(200);
    expect(toolJson(rpcBody(res))).toMatchObject({ username: 'alice', groups: ['edr-analysts'], isAdmin: false, uid: 'u-123' });
  });
});

describe('LiteLLM relay', () => {
  test('x-litellm-api-key + token + internal Host: 200 with the token\'s identity; the key is never logged', async () => {
    const { app } = makeApp(baseEnv(keys), {}, TEST_TOOLS);
    const key = 'sk-litellm-example-0123456789';
    const res = await call(app, await mint(keys.rsa), 'whoami', {}, { 'x-litellm-api-key': key, Host: 'bdhelper-internal:3000' });
    expect(res.status).toBe(200);
    expect(toolJson(rpcBody(res)).username).toBe('alice');
    for (const l of lines) expect(l).not.toContain(key);
  });

  test('a 401 through the internal host still points at the public metadata URL', async () => {
    const { app } = makeApp(baseEnv(keys));
    const res = await post(app, legacyInit(), null, { Host: 'bdhelper-internal:3000' });
    expect(res.status).toBe(401);
    expect(res.headers['www-authenticate']).toContain(`resource_metadata="${METADATA_URL}"`);
  });
});

describe('transport hardening', () => {
  test('GET /mcp: 405 with Allow: POST', async () => {
    const { app } = makeApp(baseEnv(keys));
    const res = await request(app).get('/mcp').set('Host', HOST);
    expect(res.status).toBe(405);
    expect(res.headers.allow).toBe('POST');
    expectOneRefusal(405, 'method GET not allowed');
  });

  test('GET /mcp 405 (an SSE probe the spec lets us refuse) is no error-log record; other methods still are', async () => {
    const recorded: Array<{ status?: number; kind: string }> = [];
    const app = express();
    app.use(errorResponseLogger({ record: ev => recorded.push({ status: ev.status, kind: ev.kind }), warn: () => undefined, error: () => undefined }));
    registerMcp(app, {}, { config: readMcpConfig(baseEnv(keys)), tools: TOOLS });
    const get = await request(app).get('/mcp').set('Host', HOST);
    expect(get.status).toBe(405);
    expect(get.headers.allow).toBe('POST');
    // still one console line, at info level
    expect(refusals()).toEqual([expect.stringContaining('[mcp] 405 method GET not allowed')]);
    expect(recorded).toEqual([]);
    const put = await request(app).put('/mcp').set('Host', HOST);
    expect(put.status).toBe(405);
    expect(recorded).toEqual([{ status: 405, kind: 'PUT' }]);
    // GET at info level (console.log), PUT stays a warning
    const said = (m: 'log' | 'warn') => (console[m] as unknown as jest.Mock).mock.calls.map(c => c.map(String).join(' '));
    expect(said('log')).toEqual(expect.arrayContaining([expect.stringContaining('[mcp] 405 method GET not allowed')]));
    expect(said('warn').some(l => l.includes('method GET not allowed'))).toBe(false);
    expect(said('warn')).toEqual(expect.arrayContaining([expect.stringContaining('[mcp] 405 method PUT not allowed')]));
  });

  test('a Host that is neither the resource host nor allowed: 403, the value logged', async () => {
    const { app } = makeApp(baseEnv(keys));
    const res = await post(app, legacyInit(), await mint(keys.rsa), { Host: 'evil.example.test' });
    expect(res.status).toBe(403);
    expectOneRefusal(403, 'host "evil.example.test" not allowed (allowed: bdhelper.example.test, bdhelper-internal; an internal service name goes in MCP_ALLOWED_HOSTS)');
  });

  test('Origin: absent passes, foreign refused, configured allowed', async () => {
    const { app } = makeApp(baseEnv(keys, { MCP_ALLOWED_ORIGINS: 'https://chat.example.test' }));
    const token = await mint(keys.rsa);
    expect((await post(app, legacyInit(), token, { Origin: 'https://evil.example.test' })).status).toBe(403);
    expectOneRefusal(403, 'origin "https://evil.example.test" not allowed');
    expect((await post(app, legacyInit(), token, { Origin: 'https://chat.example.test' })).status).toBe(200);
  });

  test('per-user rate limit: 429 with Retry-After', async () => {
    const { app } = makeApp(baseEnv(keys, { MCP_RATE_LIMIT_PER_MIN: '2' }));
    const token = await mint(keys.rsa);
    expect((await post(app, legacyInit(), token)).status).toBe(200);
    expect((await post(app, legacyInit(), token)).status).toBe(200);
    const res = await post(app, legacyInit(), token);
    expect(res.status).toBe(429);
    expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
    expectOneRefusal(429, 'rate limit 2/min exceeded (user alice)');
    // another user has a window of their own
    expect((await post(app, legacyInit(), await mint(keys.rsa, accessClaims({ sub: 'u-456', preferred_username: 'bob' })))).status).toBe(200);
  });

  test('body over MCP_BODY_LIMIT: 413', async () => {
    const { app } = makeApp(baseEnv(keys, { MCP_BODY_LIMIT: '1kb' }));
    const res = await post(app, { ...legacyInit(), pad: 'x'.repeat(4000) }, await mint(keys.rsa));
    expect(res.status).toBe(413);
    expectOneRefusal(413, 'body over MCP_BODY_LIMIT (1kb) (user alice)');
  });
});

describe('protected-resource metadata', () => {
  const expected = {
    resource: RESOURCE,
    authorization_servers: [ISSUER],
    scopes_supported: ['openid', 'email', 'profile', 'offline_access', 'bdhelper-mcp'],
    bearer_methods_supported: ['header'],
    resource_name: 'BitDefender Helper tool',
  };
  test.each(['/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-protected-resource'])('%s', async path => {
    const { app } = makeApp(baseEnv(keys));
    // built from MCP_RESOURCE_URL, whatever Host the request came with
    const res = await request(app).get(path).set('Host', 'bdhelper-internal:3000');
    expect(res.status).toBe(200);
    expect(res.body).toEqual(expected);
  });
});

describe('configuration states', () => {
  test('MCP_ENABLED=false: nothing mounted, 404', async () => {
    const { app, mcp } = makeApp(baseEnv(keys, { MCP_ENABLED: 'false' }));
    expect(mcp.active).toBe(false);
    expect((await post(app, legacyInit(), await mint(keys.rsa))).status).toBe(404);
    expect((await request(app).get('/.well-known/oauth-protected-resource/mcp')).status).toBe(404);
  });

  test('incomplete configuration: one startup error, 503 on /mcp and the metadata', async () => {
    const { app, mcp } = makeApp(baseEnv(keys, { MCP_ISSUER: '', MCP_ALLOWED_ALGS: 'RS256,HS256' }));
    expect(mcp.active).toBe(false);
    const startup = mcpLines();
    expect(startup).toHaveLength(1);
    expect(startup[0]).toContain('MCP endpoint NOT available, /mcp answers 503: MCP_ISSUER is not set');
    expect(startup[0]).toContain('MCP_ALLOWED_ALGS has HS256');
    lines.length = 0;
    expect((await post(app, legacyInit(), await mint(keys.rsa))).status).toBe(503);
    expectOneRefusal(503, 'configuration incomplete');
    expect((await request(app).get('/.well-known/oauth-protected-resource/mcp')).status).toBe(503);
  });

  test('an unreadable MCP_BODY_LIMIT and a plain-http JWKS on another host are startup errors', () => {
    const cfg = readMcpConfig(baseEnv(keys, { MCP_BODY_LIMIT: 'invalid', MCP_JWKS_URL: 'http://auth.example.test/application/o/bdhelper-mcp/jwks/' }));
    expect(cfg.errors.join('\n')).toContain('MCP_BODY_LIMIT="invalid"');
    expect(cfg.errors.join('\n')).toContain('must be https');
    expect(readMcpConfig(baseEnv(keys, { MCP_BODY_LIMIT: '1mb' })).bodyLimitBytes).toBe(1024 * 1024);
  });
});

describe('review fixes', () => {
  test('a token that fails its signature check names its user only as an unverified claim, not in the error record', async () => {
    const recorded: Array<Record<string, any>> = [];
    const app = express();
    app.use(stripMcpHeaders);
    app.use(errorResponseLogger({ record: ev => { recorded.push(ev as any); }, quiet: fn => fn() }));
    registerMcp(app, {}, { config: readMcpConfig(baseEnv(keys)) });
    const forged = await mint({ privateKey: keys.other.privateKey, kid: 'rsa-1' }, accessClaims({ preferred_username: 'ceo\nfake line' }));
    await post(app, legacyInit(), forged);
    const r = refusals();
    expect(r).toHaveLength(1);
    expect(r[0]).toContain('(token claims user ceo fake line, unverified)');
    expect(r[0]).not.toContain('(user ');
    expect(recorded).toHaveLength(1);
    expect(recorded[0].context.user).toBeUndefined();
  });

  test('control characters in token fields cannot forge log lines', async () => {
    const { app } = makeApp(baseEnv(keys));
    await post(app, legacyInit(), await mint(keys.rsa, accessClaims({ iss: 'https://evil.example.test/\n[mcp] 200 fake' })));
    const r = refusals();
    expect(r).toHaveLength(1);
    expect(r[0]).not.toContain('\n');
  });

  test('/MCP and /mcp/ are the same route: forward-auth headers stripped there too', async () => {
    expect(isMcpPath('/MCP')).toBe(true);
    expect(isMcpPath('/Mcp/')).toBe(true);
    expect(isMcpPath('/.WELL-KNOWN/oauth-protected-resource/mcp')).toBe(true);
    expect(isMcpPath('/mcpx')).toBe(false);
    expect(skipsGlobalBodyParser('/MCP/')).toBe(true);
    const { app } = makeApp(baseEnv(keys), {}, TEST_TOOLS);
    const res = await request(app).post('/MCP').set('Host', HOST).set('Accept', 'application/json, text/event-stream')
      .set('Content-Type', 'application/json').set('MCP-Protocol-Version', LEGACY_VERSION)
      .set('Authorization', `Bearer ${await mint(keys.rsa)}`).set('X-Authentik-Username', 'mallory')
      .send(JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'whoami', arguments: {} } }));
    expect(res.status).toBe(200);
    expect(toolJson(rpcBody(res)).username).toBe('alice');
    for (const l of lines) expect(l).not.toContain('mallory');
  });

  test('a body that is not JSON: 415, never read by the SDK', async () => {
    const { app } = makeApp(baseEnv(keys));
    const res = await request(app).post('/mcp').set('Host', HOST).set('Content-Type', 'text/plain')
      .set('Authorization', `Bearer ${await mint(keys.rsa)}`).send('{"jsonrpc":"2.0"}');
    expect(res.status).toBe(415);
    expectOneRefusal(415, 'Content-Type "text/plain" is not application/json (user alice)');
  });

  test('malformed JSON: 400, the body is not quoted in the log', async () => {
    const { app } = makeApp(baseEnv(keys));
    const res = await request(app).post('/mcp').set('Host', HOST).set('Content-Type', 'application/json')
      .set('Authorization', `Bearer ${await mint(keys.rsa)}`).send('{"secret-value-xyz": ');
    expect(res.status).toBe(400);
    expectOneRefusal(400, 'invalid JSON body (entity.parse.failed)');
    for (const l of lines) expect(l).not.toContain('secret-value-xyz');
  });
});
