/**
 * The MCP endpoint inside the real server (EDRAPIServer): mounted before the catch-all, its own body parser,
 * forward-auth headers stripped before the HTTP error logger, real status / inventory sources, audit in the
 * dashboard store.
 */
import request from 'supertest';
import { EDRAPIServer } from '../../src/server/api-server.js';
import { startJwks, mint, rpcBody, toolJson, HOST, LEGACY_VERSION, RESOURCE, ISSUER, type Keys } from './helpers';

jest.mock('../../src/client/edr-client.js');

let keys: Keys;
let server: EDRAPIServer;
let lines: string[];
const spies: jest.SpyInstance[] = [];
const ENV = ['MCP_ENABLED', 'MCP_RESOURCE_URL', 'MCP_ISSUER', 'MCP_JWKS_URL'];

beforeAll(async () => {
  keys = await startJwks();
  Object.assign(process.env, { MCP_ENABLED: 'true', MCP_RESOURCE_URL: RESOURCE, MCP_ISSUER: ISSUER, MCP_JWKS_URL: keys.jwksUrl });
  server = new EDRAPIServer();
});
afterAll(async () => {
  await server.stop();
  for (const k of ENV) delete process.env[k];
  keys.server.close();
});
beforeEach(() => {
  lines = [];
  for (const m of ['log', 'warn', 'error'] as const) {
    spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); }));
  }
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

const app = () => (server as unknown as { app: import('express').Application }).app;

function callTool(token: string | null, name: string, args: Record<string, unknown> = {}, headers: Record<string, string> = {}) {
  let r = request(app()).post('/mcp').set('Host', HOST).set('Accept', 'application/json, text/event-stream')
    .set('Content-Type', 'application/json').set('MCP-Protocol-Version', LEGACY_VERSION);
  if (token) r = r.set('Authorization', `Bearer ${token}`);
  for (const [k, v] of Object.entries(headers)) r = r.set(k, v);
  return r.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }));
}

test('no token: 401 from the MCP gate (not the catch-all), one [mcp] line, the forged user nowhere', async () => {
  const res = await callTool(null, 'get_status', {}, { 'X-Authentik-Username': 'mallory', 'X-Authentik-Groups': 'edr-admins' });
  expect(res.status).toBe(401);
  expect(res.headers['www-authenticate']).toContain('resource_metadata="https://bdhelper.example.test/.well-known/oauth-protected-resource/mcp"');
  expect(lines.filter(l => l.startsWith('[mcp] 401 no bearer token'))).toHaveLength(1);
  expect(lines.filter(l => l.startsWith('[http]'))).toHaveLength(0);
  for (const l of lines) expect(l).not.toContain('mallory');
});

test('metadata document is served', async () => {
  const res = await request(app()).get('/.well-known/oauth-protected-resource/mcp');
  expect(res.status).toBe(200);
  expect(res.body.resource).toBe(RESOURCE);
});

test('a valid token runs get_status and list_hosts on the real sources; the call is audited', async () => {
  const token = await mint(keys.rsa);
  const status = await callTool(token, 'get_status');
  expect(status.status).toBe(200);
  const s = toolJson(rpcBody(status));
  expect(s.health.level).toBe('critical'); // the console is not configured in the test
  expect(s.console).toMatchObject({ configured: false, sessionHeld: false });
  const hosts = await callTool(token, 'list_hosts', { query: 'nothing-here' });
  expect(toolJson(rpcBody(hosts))).toMatchObject({ total: 0, returned: 0, truncated: false, items: [] });
  const inc = await callTool(token, 'list_incidents');
  expect(toolJson(rpcBody(inc))).toMatchObject({ error: 'console_unavailable', detail: { reason: 'not_configured' } });
  const store = (server as unknown as { dashboard: { store: { listAudit: (l: number, o: number) => Promise<{ rows: Array<{ type: string; actorUsername: string | null; detail: Record<string, unknown> | null }> }> } } }).dashboard.store;
  const audit = (await store.listAudit(50, 0)).rows.filter(r => r.type === 'mcp_tool_call');
  expect(audit.length).toBeGreaterThanOrEqual(3);
  expect(audit.every(r => r.actorUsername === 'alice')).toBe(true);
  expect(audit.map(r => r.detail?.tool)).toEqual(expect.arrayContaining(['get_status', 'list_hosts', 'list_incidents']));
});
