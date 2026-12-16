import crypto from 'crypto';
import express from 'express';
import request from 'supertest';
import { registerDiagnosticsRoutes } from '../../src/diagnostics/routes.js';
import type { RawRequest, RawResponse, Transport } from '../../src/diagnostics/transport.js';

const ROOT = '000000000000000000000001';
const CSRF = 'c'.repeat(40);
const SESS = 'sessvalue0123456789';
const DEVICE = 'd'.repeat(64);
const TOTP = '482913';
const PEM = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' }).toString();

class FakeClient {
  private session: { csrfToken: string } | null = null;
  private cookies: Record<string, string> = { lang: 'en_US' };
  calls: string[] = [];
  getBaseUrl(): string {
    return 'https://console.example.test';
  }
  getSessionCookies(): Record<string, string> {
    return { ...this.cookies };
  }
  getSessionInfo(): { csrfToken: string | null; sessionId?: string; deviceId: string } {
    return { csrfToken: this.session?.csrfToken ?? null, sessionId: this.cookies.PHPSESSID, deviceId: '' };
  }
  isAuthenticated(): boolean {
    return this.session !== null;
  }
  generateCurrentTOTP(): string {
    return TOTP;
  }
  async makeRequest(path: string, body: { method: string }): Promise<unknown> {
    this.calls.push(`${path} ${body.method}`);
    if (body.method === 'authenticate') return { type: 'exception', code: 9, exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation' };
    return { type: 'rpc', result: { csrfToken: CSRF } };
  }
  async authenticate(): Promise<unknown> {
    await this.makeRequest('/webservice/CCORE/system', { method: 'getAuthenticationKey' });
    await this.makeRequest('/webservice/CCORE/system', { method: 'authenticate' });
    await this.makeRequest('/webservice/CCORE/system', { method: 'submitTwoFactorCode' });
    this.cookies = { lang: 'en_US', PHPSESSID: SESS, deviceId: DEVICE };
    this.session = { csrfToken: CSRF };
    return { csrfToken: CSRF, phpsessid: SESS };
  }
}

function rpc(result: unknown): RawResponse {
  return { status: 200, headers: { 'content-type': 'text/javascript;charset=UTF-8' }, bodyText: JSON.stringify({ type: 'rpc', tid: 1, result }) };
}
function exc(msg: string): RawResponse {
  return { status: 200, headers: {}, bodyText: JSON.stringify({ type: 'exception', tid: 1, message: msg, code: 1, exceptionType: 'Exceptions\\Generic' }) };
}

const seen: RawRequest[] = [];
const fakeTransport: Transport = async (req) => {
  seen.push(req);
  if (req.method === 'GET') return { status: 400, headers: {}, bodyText: '{"code":3,"message":"Bad request"}' };
  const body = JSON.parse(req.body ?? '{}');
  const url = new URL(req.url);
  const svc = url.pathname.split('/')[2];
  const loggedIn = (req.headers.Cookie ?? '').includes(`PHPSESSID=${SESS}`);
  switch (`${body.action}.${body.method}`) {
    case 'SecurityManager.getProductInfo':
      return { ...rpc({ productType: 2, microservicesUrl: 'https://wbs.example.test:443/' }), headers: { 'set-cookie': ['PHPSESSID=anonsession999; path=/'] } };
    case 'SecurityManager.getLoginFormCaptcha':
      return rpc(null);
    case 'SecurityManager.getAuthenticationKey':
      return rpc(PEM);
    case 'SecurityManager.getUserInfo':
      return rpc(loggedIn ? { _id: 'u1', userName: 'someone', profile: { sessionTimeout: 1440 } } : null);
    case 'ProtectedEntitiesEPS.getRoot':
      return rpc({ _id: ROOT, name: 'Company', type: 2 });
    case 'ProtectedEntitiesEPS.readRecordsNirvana':
      if (svc !== 'CEPS') return exc('Unknown action');
      return rpc({
        total: 1,
        data: [{ _id: 'pe1', name: 'HOST-0001', type: 260, specifics: { endpointId: 'ep0000000000000000000001', isOnline: true, hasRemoteAccess: true } }],
      });
    case 'UnifiedIncidents.readRecords':
      return rpc({ total: 2, data: [{ _id: 'inc1', number: 10, type: 1, status: body.data.filter[0].value[0] }, { _id: 'inc2', number: 11, type: 2, status: 2 }] });
    case 'QuarantineEndpoints.readRecords':
      if (svc !== 'CloudEndpoints') return exc('Unknown action');
      return rpc({ success: true, data: [{ _id: 'q1', source: { endpointId: 'e' }, actionStatus: 0 }] });
    case 'Tasks.readRecords':
      return rpc({ data: [{ _id: 't1', status: 3, type: 1058304 }] });
    case 'Company.getCompanyCentralizedStorageLimit':
      return rpc(2684354560);
    default:
      return exc(`unhandled ${body.action}.${body.method}`);
  }
};

export const TOKEN = 'test-diagnose-token-0123456789';

function makeApp(allowed: boolean, client: unknown = new FakeClient(), allowExec = false) {
  const app = express();
  app.use(express.json());
  registerDiagnosticsRoutes(app, client, { allowed, allowExec, transport: fakeTransport, token: TOKEN, rateLimit: { max: 1000, windowMs: 60000 } });
  app.get('/api/other', (_req, res) => {
    res.json({ ok: true });
  });
  return app;
}

function assertNoSecrets(text: string) {
  for (const s of [CSRF, SESS, DEVICE, TOTP, 'anonsession999']) expect(text).not.toContain(s);
}

describe('diagnostics routes', () => {
  beforeEach(() => {
    seen.length = 0;
  });

  it('returns 403 with a hint on every route when ALLOW_DIAGNOSE is not true', async () => {
    const app = makeApp(false);
    for (const [m, p] of [
      ['get', '/api/diagnose'],
      ['get', '/api/diagnose/har-expectations'],
      ['post', '/api/diagnose/rpc'],
      ['post', '/api/diagnose/ws'],
    ] as const) {
      const res = await request(app)[m](p).send({});
      expect(res.status).toBe(403);
      expect(res.body.hint).toMatch(/ALLOW_DIAGNOSE=true/);
    }
    expect(seen.length).toBe(0);
    // other routes are untouched
    expect((await request(app).get('/api/other')).status).toBe(200);
  });

  it('token-gates every route except GET /har-expectations', async () => {
    const app = makeApp(true);
    for (const [m, p] of [
      ['get', '/api/diagnose'],
      ['get', '/api/diagnose?shell=true&endpoint=auto'],
      ['post', '/api/diagnose/rpc'],
      ['post', '/api/diagnose/ws'],
      ['get', '/api/diagnose/nope'],
    ] as const) {
      const res = await request(app)[m](p).send({});
      expect(res.status).toBe(403);
      expect(res.body.error).toMatch(/X-Diagnose-Token/);
      const wrong = await request(app)[m](p).set('X-Diagnose-Token', 'wrong').send({});
      expect(wrong.status).toBe(403);
    }
    expect((await request(app).get('/api/diagnose/har-expectations')).status).toBe(200);
  });

  it('serves the static HAR expectations', async () => {
    const res = await request(makeApp(true)).get('/api/diagnose/har-expectations');
    expect(res.status).toBe(200);
    expect(Object.keys(res.body.stages)).toEqual(expect.arrayContaining(['product_info', 'devices_ceps', 'ws_handshake', 'storage_limit']));
  });

  it('rejects invalid /rpc bodies with 400', async () => {
    const app = makeApp(true);
    expect((await request(app).post('/api/diagnose/rpc').set('X-Diagnose-Token', TOKEN).send({ service: 'Evil', kind: 'model', action: 'A', method: 'b' })).status).toBe(400);
    expect((await request(app).post('/api/diagnose/rpc').set('X-Diagnose-Token', TOKEN).send({ service: 'CCORE', kind: 'other', action: 'A', method: 'b' })).status).toBe(400);
    expect((await request(app).post('/api/diagnose/rpc').set('X-Diagnose-Token', TOKEN).send({ service: 'CCORE', kind: 'model', action: '../x', method: 'b' })).status).toBe(400);
    expect((await request(app).post('/api/diagnose/rpc').set('X-Diagnose-Token', TOKEN).send({ service: 'CCORE', kind: 'model', action: 'A', method: 'b', data: 'str' })).status).toBe(400);
    expect(seen.length).toBe(0);
  });

  it('passes a raw RPC through with the client session and redacts it', async () => {
    const res = await request(makeApp(true))
      .post('/api/diagnose/rpc').set('X-Diagnose-Token', TOKEN)
      .send({ service: 'CEPS', kind: 'model', action: 'ProtectedEntitiesEPS', method: 'readRecordsNirvana', data: { page: 1 } });
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.session).toBe('authenticate');
    expect(res.body.response.status).toBe(200);
    expect(res.body.response.body.result.total).toBe(1);
    expect(res.body.request.url).toBe(`https://console.example.test/webservice/CEPS/model?csrfToken=<redacted:len=40>`);
    expect(res.body.request.cookieNames).toEqual(['lang', 'PHPSESSID', 'deviceId']);
    expect(seen[0].headers['X-Requested-With']).toBe('XMLHttpRequest');
    assertNoSecrets(JSON.stringify(res.body));
  });

  it('refuses to type a WS command unless ALLOW_EXEC is true', async () => {
    const res = await request(makeApp(true, new FakeClient(), false)).post('/api/diagnose/ws').set('X-Diagnose-Token', TOKEN).send({ endpointId: 'ep0000000000000000000001', command: 'whoami' });
    expect(res.status).toBe(403);
    expect(res.body.error).toMatch(/ALLOW_EXEC/);
    const bad = await request(makeApp(true)).post('/api/diagnose/ws').set('X-Diagnose-Token', TOKEN).send({ endpointId: 'HOST NAME' });
    expect(bad.status).toBe(400);
  });

  it('runs the full checklist against a fake console and never leaks secrets', async () => {
    const client = new FakeClient();
    const res = await request(makeApp(true, client)).get('/api/diagnose?host=HOST-0001&incident=auto').set('X-Diagnose-Token', TOKEN);
    expect(res.status).toBe(200);
    const byId = Object.fromEntries((res.body.stages as Array<{ id: string }>).map((s) => [s.id, s]));
    const st = (id: string) => (byId[id] as { status: string }).status;
    expect(st('product_info')).toBe('pass');
    expect(st('captcha')).toBe('pass');
    expect(st('auth_key')).toBe('pass');
    expect(byId.auth_key.observed.modulusBits).toBe(2048);
    expect(byId.auth_key.observed.hasHashField).toBe(false);
    expect(st('session_probe')).toBe('pass');
    expect(byId.session_probe.observed).toMatchObject({ anonymous: 'none', client: 'none' });
    expect(st('login')).toBe('pass');
    expect(byId.login.observed.path).toBe('2fa_submitted');
    expect(byId.login.observed.csrfTokenLength).toBe(40);
    expect(byId.login.observed.loginTrace.map((e: { method: string }) => e.method)).toEqual(['getAuthenticationKey', 'authenticate', 'submitTwoFactorCode']);
    expect(st('network_root')).toBe('pass');
    expect(st('devices_ceps')).toBe('pass');
    expect(byId.devices_ceps.observed.ccoreVariant.accepted).toBe(false);
    expect(st('device_resolve')).toBe('pass');
    expect(byId.device_resolve.observed.chosen.endpointId).toBe('ep0000000000000000000001');
    expect(st('incidents_list')).toBe('pass');
    expect(byId.incidents_list.observed.statusProbe.status3.status).toBe(3);
    expect(st('incident_detail')).toBe('fail'); // fake console has no Xdr handlers
    expect(byId.incident_detail.observed.calls.map((c: { call: string }) => c.call)).toEqual([
      'XdrAlerts.getAlertsForIncident',
      'XdrNodes.getNodesForIncident',
      'XdrRisks.getXdrRisksSummary',
    ]);
    expect(st('quarantine_list')).toBe('pass');
    expect(st('tasks_list')).toBe('pass');
    expect(st('ws_discovery')).toBe('pass');
    expect(byId.ws_discovery.observed.resolvedWss).toBe('wss://wbs.example.test/services-v2/?EIO=4&transport=websocket');
    expect(st('ws_handshake')).toBe('skip');
    expect(st('storage_limit')).toBe('pass');
    expect(res.body.summary).toMatchObject({ fail: 1, skip: 1 });
    expect(client.makeRequest).toBe(FakeClient.prototype.makeRequest); // login trace restored
    assertNoSecrets(JSON.stringify(res.body));
  });

  it('?login=false skips login and session-dependent stages', async () => {
    const res = await request(makeApp(true)).get('/api/diagnose?login=false').set('X-Diagnose-Token', TOKEN);
    const byId = Object.fromEntries((res.body.stages as Array<{ id: string; status: string }>).map((s) => [s.id, s.status]));
    expect(byId.login).toBe('skip');
    expect(byId.network_root).toBe('skip');
    expect(byId.product_info).toBe('pass');
  });
});
