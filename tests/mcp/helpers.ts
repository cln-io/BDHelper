/** Shared fixtures of the MCP tests: a local JWKS server, token minting, an app with the endpoint, RPC helpers. */
import express from 'express';
import http from 'http';
import type { AddressInfo } from 'net';
import request from 'supertest';
import { exportJWK, generateKeyPair, SignJWT, type JWTPayload, type CryptoKey } from 'jose';
import { registerMcp, stripMcpHeaders, type McpHandle } from '../../src/mcp/index';
import { readMcpConfig } from '../../src/mcp/config';
import type { McpDeps } from '../../src/mcp/deps';
import type { AnyTool } from '../../src/mcp/registry';
import { errorResponseLogger } from '../../src/server/error-log';

export const HOST = 'bdhelper.example.test';
export const RESOURCE = `https://${HOST}/mcp`;
export const ISSUER = 'https://auth.example.test/application/o/bdhelper-mcp/';
export const METADATA_URL = `https://${HOST}/.well-known/oauth-protected-resource/mcp`;

export interface Keys {
  rsa: { privateKey: CryptoKey; kid: string };
  ec: { privateKey: CryptoKey; kid: string };
  other: { privateKey: CryptoKey; kid: string };
  jwksUrl: string;
  server: http.Server;
  /** JWKS GETs served so far. */
  hits: () => number;
}

export async function startJwks(): Promise<Keys> {
  const rsa = await generateKeyPair('RS256', { extractable: true });
  const ec = await generateKeyPair('ES256', { extractable: true });
  const other = await generateKeyPair('RS256', { extractable: true });
  const jwks = {
    keys: [
      { ...(await exportJWK(rsa.publicKey)), kid: 'rsa-1', alg: 'RS256', use: 'sig' },
      { ...(await exportJWK(ec.publicKey)), kid: 'ec-1', alg: 'ES256', use: 'sig' },
    ],
  };
  let hits = 0;
  const server = http.createServer((req, res) => {
    hits++;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(jwks));
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as AddressInfo).port;
  return {
    rsa: { privateKey: rsa.privateKey, kid: 'rsa-1' },
    ec: { privateKey: ec.privateKey, kid: 'ec-1' },
    other: { privateKey: other.privateKey, kid: 'unknown-9' },
    jwksUrl: `http://127.0.0.1:${port}/application/o/bdhelper-mcp/jwks/`,
    server,
    hits: () => hits,
  };
}

export function baseEnv(keys: Keys, extra: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    MCP_ENABLED: 'true',
    MCP_RESOURCE_URL: RESOURCE,
    MCP_ISSUER: ISSUER,
    MCP_JWKS_URL: keys.jwksUrl,
    MCP_ALLOWED_HOSTS: 'bdhelper-internal',
    ...extra,
  };
}

export function accessClaims(over: JWTPayload = {}): JWTPayload {
  return {
    iss: ISSUER,
    aud: RESOURCE,
    sub: 'u-123',
    azp: RESOURCE,
    uid: 'uid-123',
    scope: 'openid email profile offline_access bdhelper-mcp',
    preferred_username: 'alice',
    name: 'Alice Example',
    email: 'alice@example.com',
    groups: ['edr-analysts'],
    ...over,
  };
}

export async function mint(key: { privateKey: CryptoKey; kid: string }, claims: JWTPayload = accessClaims(), opts: { alg?: string; expSec?: number; nbfSec?: number } = {}): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  let jwt = new SignJWT(claims).setProtectedHeader({ alg: opts.alg ?? (key.kid.startsWith('ec') ? 'ES256' : 'RS256'), kid: key.kid, typ: 'JWT' }).setIssuedAt(now);
  if (!('exp' in claims)) jwt = jwt.setExpirationTime(now + (opts.expSec ?? 300));
  if (opts.nbfSec !== undefined) jwt = jwt.setNotBefore(now + opts.nbfSec);
  return jwt.sign(key.privateKey);
}

/** An unsigned (alg none) token. */
export function unsignedToken(claims: JWTPayload): string {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ ...claims, exp: Math.floor(Date.now() / 1000) + 300 })}.`;
}

export function makeApp(env: NodeJS.ProcessEnv, deps: Omit<McpDeps, 'config'> = {}, tools?: readonly AnyTool[]): { app: express.Application; mcp: McpHandle } {
  const app = express();
  app.use(stripMcpHeaders);
  app.use(errorResponseLogger({ record: null, quiet: fn => fn() }));
  const mcp = registerMcp(app, deps, { config: readMcpConfig(env), tools });
  app.use((_req, res) => { res.status(404).json({ error: 'Route not found' }); });
  return { app, mcp };
}

export const LEGACY_VERSION = '2025-11-25';
export const MODERN_VERSION = '2026-07-28';

export function post(app: express.Application, body: unknown, token: string | null, headers: Record<string, string> = {}): request.Test {
  let r = request(app).post('/mcp').set('Host', HOST).set('Accept', 'application/json, text/event-stream').set('Content-Type', 'application/json');
  if (token) r = r.set('Authorization', `Bearer ${token}`);
  for (const [k, v] of Object.entries(headers)) r = r.set(k, v);
  return r.send(JSON.stringify(body));
}

/** The JSON-RPC message of a response (plain JSON or the first SSE data frame). */
export function rpcBody(res: request.Response): any {
  const type = String(res.headers['content-type'] ?? '');
  if (type.includes('text/event-stream')) {
    const line = res.text.split('\n').find(l => l.startsWith('data:'));
    return line ? JSON.parse(line.slice(5)) : null;
  }
  return res.body;
}

export const legacyInit = (id = 1) => ({
  jsonrpc: '2.0', id, method: 'initialize',
  params: { protocolVersion: LEGACY_VERSION, capabilities: {}, clientInfo: { name: 'test-client', version: '1.0.0' } },
});

/** A 2026-07-28 request: the per-request envelope in params._meta, plus the protocol-version header. */
export function modern(method: string, params: Record<string, unknown> = {}, id = 1): { body: unknown; headers: Record<string, string> } {
  return {
    body: {
      jsonrpc: '2.0', id, method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': MODERN_VERSION,
          'io.modelcontextprotocol/clientInfo': { name: 'test-client', version: '1.0.0' },
          'io.modelcontextprotocol/clientCapabilities': {},
        },
      },
    },
    headers: { 'MCP-Protocol-Version': MODERN_VERSION, 'Mcp-Method': method, ...(typeof params.name === 'string' ? { 'Mcp-Name': params.name } : typeof params.uri === 'string' ? { 'Mcp-Name': params.uri } : {}) },
  };
}

/** Parsed JSON of a tool result's first text block. */
export function toolJson(msg: any): any {
  const text = msg?.result?.content?.[0]?.text;
  try { return JSON.parse(text); } catch { return text; }
}
