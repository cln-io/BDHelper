/**
 * Firewall check (src/diagnose/network.ts): target discovery, per-target verdicts with fake
 * sockets, the ticket text, and GET /dashboard/api/network (the Status page card; /setup/api/network is gone).
 */
import express from 'express';
import request from 'supertest';
import { buildTicket, checkTarget, classifyTcpError, runNetworkCheck, ssoHostOf, targetsFrom, type NetworkTargetResult } from '../../src/diagnose/network.js';
import { defaultDiagDeps, type DiagDeps } from '../../src/diagnose/runner.js';
import type { RawRequest, Transport } from '../../src/diagnostics/transport.js';
import { createSetupApiRouter } from '../../src/setup/routes.js';
import { createDashboardApiRouter } from '../../src/dashboard/routes.js';
import { DashboardStore } from '../../src/dashboard/store.js';
import type { FileQueuePort } from '../../src/dashboard/queue-port.js';
import { GOOD_PEER, netDeps, PASSWORD, rpc, SEED } from '../setup/helpers.js';

const ENV: NodeJS.ProcessEnv = {
  BITDEFENDER_BASE_URL: 'https://console.example.test',
  BITDEFENDER_USERNAME: 'svc-user',
  BITDEFENDER_PASSWORD: Buffer.from(PASSWORD).toString('base64'),
  BITDEFENDER_MFA_SEED: SEED,
};

const ADDR: Record<string, string> = {
  'console.example.test': '192.0.2.10',
  'login.example.test': '192.0.2.202',
  'wbs.example.test': '192.0.2.20',
  'proxy.example.test': '192.0.2.99',
};

/** Console answering the anonymous discovery RPCs: SSO on login.example.test, websocket on wbs. */
function discoveryTransport(seen: RawRequest[] = [], sso: unknown = { domain: 'Login.Example.Test', subdomain: null }): Transport {
  return async req => {
    seen.push(req);
    if (req.method === 'GET') return { status: 200, headers: { server: 'nginx' }, bodyText: '' };
    const body = JSON.parse(req.body ?? '{}') as { method: string };
    if (body.method === 'getSsoDomain') return rpc(sso);
    if (body.method === 'getProductInfo') return rpc({ microservicesUrl: 'https://wbs.example.test/' });
    return rpc(null);
  };
}

const errno = (message: string, code: string) => Object.assign(new Error(message), { code });

function deps(over: Partial<DiagDeps> = {}, env: NodeJS.ProcessEnv = ENV): DiagDeps {
  return {
    ...defaultDiagDeps,
    ...netDeps({ env }),
    lookup: async (h: string) => {
      if (!ADDR[h]) throw errno(`getaddrinfo ENOTFOUND ${h}`, 'ENOTFOUND');
      return [{ address: ADDR[h], family: 4 }];
    },
    transport: discoveryTransport(),
    env,
    ...over,
  };
}

/** tcpConnect that hangs (until the signal aborts) for a silently dropped address. */
const dropping = (dropped: string[], refused: string[] = []): DiagDeps['tcpConnect'] => o => new Promise<void>((resolve, reject) => {
  if (refused.includes(o.host)) { reject(errno(`connect ECONNREFUSED ${o.host}:${o.port}`, 'ECONNREFUSED')); return; }
  if (!dropped.includes(o.host)) { resolve(); return; }
  o.signal.addEventListener('abort', () => reject(o.signal.reason instanceof Error ? o.signal.reason : new Error('aborted')), { once: true });
});

beforeAll(() => {
  jest.spyOn(console, 'log').mockImplementation(() => undefined);
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});
afterAll(() => jest.restoreAllMocks());

describe('classification', () => {
  it('maps connect errors to verdicts', () => {
    const timeout = Object.assign(new Error('timed out after 5000 ms'), { name: 'TimeoutError' });
    expect(classifyTcpError(timeout)).toBe('blocked');
    expect(classifyTcpError(errno('connect ETIMEDOUT', 'ETIMEDOUT'))).toBe('blocked');
    expect(classifyTcpError(errno('connect EHOSTUNREACH', 'EHOSTUNREACH'))).toBe('blocked');
    expect(classifyTcpError(errno('connect ECONNREFUSED', 'ECONNREFUSED'))).toBe('refused');
    expect(classifyTcpError(errno('read ECONNRESET', 'ECONNRESET'))).toBe('refused');
    expect(classifyTcpError(new Error('weird'))).toBe('unknown');
  });

  it('parses getSsoDomain like the client (string or {domain})', () => {
    expect(ssoHostOf('Login.Example.Test ')).toBe('login.example.test');
    expect(ssoHostOf({ domain: 'login.example.test', subdomain: null })).toBe('login.example.test');
    expect(ssoHostOf(null)).toBeNull();
    expect(ssoHostOf('')).toBeNull();
    expect(ssoHostOf('https://x/y')).toBeNull();
    expect(ssoHostOf('login.example.test:8443')).toBe('login.example.test:8443');
    expect(ssoHostOf('user:secret@login.example.test')).toBeNull();
    expect(ssoHostOf('login.example.test?token=abc')).toBeNull();
    const { targets } = targetsFrom(ENV, { ssoHost: 'login.example.test:8443', microservicesUrl: null, notes: [] });
    expect(targets.find(t => t.key === 'sso')).toMatchObject({ host: 'login.example.test', port: 8443 });
  });

  it('the run cap cutting a connect short is unknown, not blocked; any reachable address wins', async () => {
    const ctl = new AbortController();
    const spec0 = { key: 'sso' as const, label: 'SSO', host: 'login.example.test', port: 443, purpose: 'SSO', source: 's' };
    setTimeout(() => ctl.abort(Object.assign(new Error('timed out after 20 ms'), { name: 'TimeoutError' })), 20);
    const capped = await checkTarget(spec0, deps({ tcpConnect: dropping(['192.0.2.202']) }), ctl.signal, 5000);
    expect(capped.status).toBe('unknown');
    const multi = await checkTarget(spec0, deps({
      lookup: async () => [{ address: '10.0.0.1', family: 4 }, { address: '10.0.0.2', family: 4 }],
      tcpConnect: dropping(['10.0.0.1']),
    }), new AbortController().signal, 30);
    expect(multi).toMatchObject({ status: 'reachable', addresses: ['10.0.0.2', '10.0.0.1'] });
  });

  const spec = { key: 'sso' as const, label: 'SSO login host', host: 'login.example.test', port: 443, purpose: 'SSO', source: 'getSsoDomain' };

  it('silent drop → blocked after the TCP timeout; RST → refused; no name → dns-failed', async () => {
    const run = new AbortController().signal;
    const blocked = await checkTarget(spec, deps({ tcpConnect: dropping(['192.0.2.202']) }), run, 30);
    expect(blocked).toMatchObject({ status: 'blocked', addresses: ['192.0.2.202'], tcpMs: null });
    expect(blocked.error).toMatch(/^tcp: timed out after 30 ms/);
    expect(blocked.hint).toMatch(/silently dropping/);
    const refused = await checkTarget(spec, deps({ tcpConnect: dropping([], ['192.0.2.202']) }), run);
    expect(refused).toMatchObject({ status: 'refused' });
    const dnsFailed = await checkTarget({ ...spec, host: 'nowhere.example.test' }, deps(), run);
    expect(dnsFailed).toMatchObject({ status: 'dns-failed', addresses: [] });
  });

  it('TLS handshake failure → tls-error; untrusted chain is reachable with a hint; HTTP status recorded', async () => {
    const run = new AbortController().signal;
    const tlsErr = await checkTarget(spec, deps({ tlsProbe: async () => { throw errno('socket hang up', 'ECONNRESET'); } }), run);
    expect(tlsErr.status).toBe('tls-error');
    const untrusted = await checkTarget(spec, deps({ tlsProbe: async () => ({ ...GOOD_PEER, authorized: false, authorizationError: 'SELF_SIGNED_CERT_IN_CHAIN' }) }), run);
    expect(untrusted).toMatchObject({ status: 'reachable', tlsAuthorized: false, httpStatus: 200, server: 'nginx' });
    expect(untrusted.hint).toMatch(/not a firewall one/);
  });
});

describe('targets', () => {
  it('derives console, SSO, websocket, API and proxy; strips proxy userinfo; proxied API goes via proxy', () => {
    const env = { ...ENV, BITDEFENDER_API_URL: 'https://cloudgz.gravityzone.bitdefender.com', HTTPS_PROXY: 'http://user:pw@proxy.example.test:8080', NO_PROXY: '.example.test' };
    const { targets, notes } = targetsFrom(env, { ssoHost: 'login.example.test', microservicesUrl: 'https://wbs.example.test/', notes: [] });
    expect(targets.map(t => [t.key, t.host, t.port])).toEqual([
      ['console', 'console.example.test', 443],
      ['sso', 'login.example.test', 443],
      ['websocket', 'wbs.example.test', 443],
      ['api', 'cloudgz.gravityzone.bitdefender.com', 443],
      ['proxy', 'proxy.example.test', 8080],
    ]);
    expect(targets[3].viaProxy).toBe('http://proxy.example.test:8080');
    expect(JSON.stringify(targets)).not.toContain('pw@');
    expect(notes).toEqual([]);
  });

  it('merges a destination named twice, and notes a console host outside NO_PROXY', () => {
    const env = { ...ENV, BITDEFENDER_API_URL: 'https://console.example.test', HTTPS_PROXY: 'http://proxy.example.test:8080', NO_PROXY: 'localhost' };
    const { targets, notes } = targetsFrom({ ...env, NO_PROXY: 'console.example.test' }, { ssoHost: 'console.example.test', microservicesUrl: null, notes: [] });
    expect(targets.filter(t => t.host === 'console.example.test')).toHaveLength(1);
    expect(targets[0].label).toBe('Console + SSO login host + Public API host');
    expect(notes.join(' ')).toMatch(/No websocket host/);
    const n2 = targetsFrom(env, { ssoHost: null, microservicesUrl: null, notes: [] }).notes;
    expect(n2.join(' ')).toMatch(/console\.example\.test is not in NO_PROXY/);
  });
});

describe('runNetworkCheck + ticket', () => {
  it('reports the dropped SSO host as NEW and the rest as already allowed, within the cap', async () => {
    const seen: RawRequest[] = [];
    const t0 = Date.now();
    const rep = await runNetworkCheck(deps({ tcpConnect: dropping(['192.0.2.202']), transport: discoveryTransport(seen) }), { hostname: 'swarm-node-1', tcpTimeoutMs: 50, totalCapMs: 2000 });
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(rep.sourceNode).toBe('swarm-node-1');
    expect(rep.targets.map(t => [t.key, t.status])).toEqual([['console', 'reachable'], ['sso', 'blocked'], ['websocket', 'reachable']]);
    expect(rep.unreachable).toBe(1);
    // discovery is anonymous: no cookie but lang, no credentials in the body
    const rpcs = seen.filter(r => r.method === 'POST').map(r => (JSON.parse(r.body ?? '{}') as { method: string }).method).sort();
    expect(rpcs).toEqual(['getProductInfo', 'getSsoDomain']);
    expect(JSON.stringify(seen)).not.toContain(PASSWORD);
    expect(rep.ticket).toContain('outbound TCP 443 from the swarm node(s) hosting the bdhelper service to');
    expect(rep.ticket).toMatch(/login\.example\.test \(192\.0\.2\.202\) TCP 443: SSO login host.*\n {3}-> NEW, currently dropped/);
    expect(rep.ticket).toMatch(/console\.example\.test \(192\.0\.2\.10\) TCP 443: .*\n {3}-> already allowed, keep/);
    expect(rep.ticket).toMatch(/wbs\.example\.test \(192\.0\.2\.20\) TCP 443/);
    expect(rep.ticket).toContain('To open: login.example.test (192.0.2.202):443.');
    expect(rep.ticket).toContain('swarm-node-1');
  });

  it('a blocked console still yields its row, and the WS host falls back to BITDEFENDER_WS_URL', async () => {
    const env = { ...ENV, BITDEFENDER_WS_URL: 'wss://wbs.example.test' };
    const hang: Transport = req => new Promise((_res, rej) => setTimeout(() => rej(new Error(`timeout after ${req.timeoutMs} ms`)), 40));
    const rep = await runNetworkCheck(deps({ tcpConnect: dropping(['192.0.2.10']), transport: hang }, env), { hostname: 'n', tcpTimeoutMs: 30, discoveryMs: 40, totalCapMs: 2000 });
    expect(rep.targets.map(t => [t.key, t.status])).toEqual([['console', 'blocked'], ['websocket', 'reachable']]);
    expect(rep.targets[1].source).toBe('BITDEFENDER_WS_URL');
    expect(rep.notes.join(' ')).toMatch(/getSsoDomain on the console/);
  });

  it('ticket lists every verdict wording', () => {
    const base: Omit<NetworkTargetResult, 'status' | 'host'> = { key: 'console', label: 'x', port: 443, purpose: 'p', source: 's', via: 'direct', addresses: ['192.0.2.1'], tcpMs: 1, tlsAuthorized: true, httpStatus: 200, server: null, error: null, hint: null };
    const t = buildTicket([
      { ...base, host: 'a', status: 'reachable' },
      { ...base, host: 'b', status: 'refused', error: 'tcp: connect ECONNREFUSED' },
      { ...base, host: 'c', status: 'dns-failed', addresses: [] },
      { ...base, host: 'd', status: 'reachable', via: 'proxy', addresses: [] },
      { ...base, host: 'e', status: 'blocked', via: 'proxy', addresses: [] },
      { ...base, host: 'proxy', port: 8080, status: 'blocked' },
    ], 'node', '2026-11-06T00:00:00.000Z');
    expect(t).toContain('to the destinations below (TCP 8080 where listed).');
    expect(t).toContain('1. a (192.0.2.1) TCP 443: p\n   -> already allowed, keep');
    expect(t).toContain('-> NEW, currently rejected (connection refused/reset) [tcp: connect ECONNREFUSED]');
    expect(t).toContain('3. c (unresolved) TCP 443');
    expect(t).toContain('4. d (via proxy) TCP 443: p\n   -> reached through the HTTPS proxy, no direct rule needed');
    expect(t).toContain('To open: b (192.0.2.1):443, proxy (192.0.2.1):8080.');
  });
});

describe('GET /dashboard/api/network', () => {
  const stores: DashboardStore[] = [];
  const port: FileQueuePort = { submit: async () => ({ jobId: 'j' }), get: async () => null, cancel: async () => true, content: async () => null };
  afterAll(async () => { for (const st of stores) await st.close(); });

  function app(env: NodeJS.ProcessEnv, over: Partial<DiagDeps> = {}) {
    const store = new DashboardStore(':memory:');
    stores.push(store);
    const a = express();
    a.use('/dashboard/api', createDashboardApiRouter({
      store, port, lookup: async () => [],
      network: {
        env, deps: { ...deps({}, env), transport: discoveryTransport(), ...over },
        rateLimit: { max: 2, windowMs: 60_000 },
        hostname: 'swarm-node-1', tcpTimeoutMs: 30, totalCapMs: 2000,
      },
    }));
    return a;
  }

  it('answers the report shape, never a secret, and rate limits', async () => {
    const env = { ...ENV, HTTPS_PROXY: 'http://user:s3cretpw@proxy.example.test:8080', NO_PROXY: '.example.test' };
    const a = app(env, { tcpConnect: dropping(['192.0.2.202']) });
    const res = await request(a).get('/dashboard/api/network');
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body).toMatchObject({ sourceNode: 'swarm-node-1', unreachable: 1 });
    expect(typeof res.body.generatedAt).toBe('string');
    expect(res.body.targets.map((t: { key: string; status: string }) => `${t.key}:${t.status}`)).toEqual(['console:reachable', 'sso:blocked', 'websocket:reachable', 'proxy:reachable']);
    for (const k of ['key', 'label', 'host', 'port', 'purpose', 'status', 'addresses', 'tcpMs', 'tlsAuthorized', 'httpStatus', 'error', 'hint']) expect(res.body.targets[0]).toHaveProperty(k);
    expect(res.body.ticket).toContain('NEW, currently dropped');
    for (const secret of [PASSWORD, ENV.BITDEFENDER_PASSWORD as string, SEED, 's3cretpw']) expect(res.text).not.toContain(secret);
    expect((await request(a).get('/dashboard/api/network')).status).toBe(200);
    expect((await request(a).get('/dashboard/api/network')).status).toBe(429);
  });

  it('is admin-only', async () => {
    const saved = process.env.DASHBOARD_ADMIN_GROUP;
    process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins';
    try {
      const a = app(ENV);
      const user = await request(a).get('/dashboard/api/network').set('X-Authentik-Username', 'joe').set('X-Authentik-Groups', 'users');
      expect(user.status).toBe(403);
      const admin = await request(a).get('/dashboard/api/network').set('X-Authentik-Username', 'root').set('X-Authentik-Groups', 'edr-admins');
      expect(admin.status).toBe(200);
    } finally {
      if (saved === undefined) delete process.env.DASHBOARD_ADMIN_GROUP; else process.env.DASHBOARD_ADMIN_GROUP = saved;
    }
  });

  it('is no longer served under /setup/api', async () => {
    const a = express();
    a.use('/setup/api', createSetupApiRouter({ env: ENV, transport: discoveryTransport(), diagDeps: deps() }));
    expect((await request(a).get('/setup/api/network')).status).toBe(404);
  });
});
