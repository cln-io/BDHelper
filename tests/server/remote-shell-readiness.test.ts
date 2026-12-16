/** Remote-shell readiness gate: probe outcomes → reasons, enforcement, pause reason, single-flight. */
import { RemoteShellGate, RemoteShellUnavailableError, describe as describeReadiness, operatorAction, unavailableBody, isRemoteShellUnavailable, logUnavailable, type RemoteShellReadiness } from '../../src/server/remote-shell-readiness';
import type { WsProbeReport } from '../../src/diagnostics/ws-probe';

function report(over: Partial<WsProbeReport>): WsProbeReport {
  return {
    ok: false, verdict: [], url: { base: 'https://wbs.example', path: '/services-v2/', wss: 'wss://wbs.example/services-v2/' },
    cookieMode: 'all', cookieNamesSent: ['PHPSESSID'], tlsVerify: true,
    connect: { ok: true, ms: 40 }, authenticate: { sent: {}, ok: true, ms: 10 }, rateLimit: null, streamStart: null,
    messages: { count: 0, bytes: 0, payloadTypes: {}, promptSeen: false, ackedByUs: 0, withoutAckCallback: 0 },
    stop: null, eventsIn: {}, eventsOut: {}, frames: [], framesDropped: 0, totalMs: 50,
    ...over,
  } as WsProbeReport;
}

function client(over: Partial<{ authed: boolean; wsUrl: string | Error }> = {}) {
  return {
    isAuthenticated: () => over.authed ?? true,
    getSessionCookies: () => ({ PHPSESSID: 'abc' }),
    getBaseUrl: () => 'https://console.example',
    discoverWebSocketUrl: async () => { if (over.wsUrl instanceof Error) throw over.wsUrl; return over.wsUrl ?? 'https://wbs.example:443/'; },
  };
}

describe('RemoteShellGate', () => {
  it('is ready when connect and authenticate both succeed, and never throws then', async () => {
    const probe = jest.fn(async () => report({ ok: true }));
    const g = new RemoteShellGate({ client: client(), probe: probe as any, log: () => {} });
    const r = await g.check();
    expect(r).toMatchObject({ ok: true, reason: 'ok', host: 'wbs.example', connectMs: 40, error: null });
    await expect(g.assertReady()).resolves.toMatchObject({ ok: true });
    expect(g.pauseReason()).toBeNull();
    expect(probe.mock.calls[0][0]).toMatchObject({ startShell: false, consoleBaseUrl: 'https://console.example', cookies: { PHPSESSID: 'abc' } });
  });

  it('reports the server rejection (code 23) and refuses jobs with a 503 error', async () => {
    const probe = async () => report({ authenticate: { sent: {}, ok: false, ms: 8, error: 'socket has been disconnected' }, serverError: { name: 'GravityZoneNxError', message: 'Authentication failed', code: 23 }, disconnectReason: 'io server disconnect' });
    const g = new RemoteShellGate({ client: client(), probe: probe as any, log: () => {} });
    const r = await g.check();
    expect(r).toMatchObject({ ok: false, reason: 'auth-rejected', error: 'Authentication failed (code 23)', serverError: { message: 'Authentication failed', code: 23 } });
    await expect(g.assertReady()).rejects.toBeInstanceOf(RemoteShellUnavailableError);
    const err = await g.assertReady().catch(e => e as RemoteShellUnavailableError);
    expect(err.status).toBe(503);
    expect(err.code).toBe('remote_shell_unavailable');
    expect(err.message).toMatch(/rejected the session \(Authentication failed \(code 23\)\)/);
    expect(g.pauseReason()).toMatch(/Authentication failed/);
  });

  it('classifies no session, no websocket URL and connect failures', async () => {
    const quiet = { log: () => {} };
    expect((await new RemoteShellGate({ client: client({ authed: false }), probe: (async () => report({})) as any, ...quiet }).check()).reason).toBe('not-logged-in');
    expect((await new RemoteShellGate({ client: client({ wsUrl: new Error('No microservicesUrl') }), probe: (async () => report({})) as any, ...quiet }).check())).toMatchObject({ reason: 'no-ws-url', error: 'No microservicesUrl' });
    const r = await new RemoteShellGate({ client: client(), probe: (async () => report({ connect: { ok: false, ms: 0, error: { message: 'connect ETIMEDOUT' } } })) as any, ...quiet }).check();
    expect(r).toMatchObject({ reason: 'connect-failed', error: 'connect ETIMEDOUT' });
    expect(describeReadiness(r)).toMatch(/cannot connect to wbs.example/);
  });

  it('REMOTE_SHELL_GATE=false reports but never refuses or pauses', async () => {
    const probe = async () => report({ authenticate: { sent: {}, ok: false, ms: 8 } });
    const g = new RemoteShellGate({ client: client(), probe: probe as any, enforce: false, log: () => {} });
    expect((await g.check()).ok).toBe(false);
    await expect(g.assertReady()).resolves.toMatchObject({ ok: false });
    expect(g.pauseReason()).toBeNull();
  });

  it('runs the first probe lazily from assertReady and shares an in-flight probe', async () => {
    let calls = 0;
    const probe = async () => { calls++; await new Promise(r => setTimeout(r, 20)); return report({ ok: true }); };
    const g = new RemoteShellGate({ client: client(), probe: probe as any, log: () => {} });
    expect(g.get()).toBeNull();
    await Promise.all([g.assertReady(), g.check(), g.check()]);
    expect(calls).toBe(1);
    expect(g.get()?.ok).toBe(true);
  });

  it('logs a state change once, not every probe', async () => {
    const lines: string[] = [];
    const probe = async () => report({ authenticate: { sent: {}, ok: false, ms: 8 }, serverError: { message: 'Authentication failed', code: 23 } });
    const g = new RemoteShellGate({ client: client(), probe: probe as any, log: l => lines.push(l), verbose: false });
    await g.check(); await g.check();
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/new file requests are refused/);
  });

  it('verbose: prints the frames, server error and disconnect reason on a state change, cookie values masked', async () => {
    const lines: string[] = [];
    const probe = async () => report({
      cookieNamesSent: ['lang', 'PHPSESSID'],
      authenticate: { sent: {}, ok: false, ms: 8, error: 'socket has been disconnected' },
      serverError: { name: 'GravityZoneNxError', message: 'Authentication failed', code: 23, data: { clientType: 'gz-console' } },
      disconnectReason: 'io server disconnect',
      frames: [{ t: 0, dir: 'send', frame: '40' }, { t: 12, dir: 'recv', frame: '40{"sid":"abc-echo"}' }, { t: 30, dir: 'recv', frame: '42["error",{"message":"Authentication failed","code":23}]' }, { t: 31, dir: 'recv', frame: '41' }, { t: 32, dir: 'recv', frame: '42["echo",{"csrfToken":"tok-0123456789abcdef"}]' }],
    });
    const c = { ...client(), getSessionCookies: () => ({ lang: 'en_US', PHPSESSID: 'abc-echo' }) };
    const g = new RemoteShellGate({ client: c, probe: probe as any, log: l => lines.push(l), verbose: true });
    await g.check(); await g.check();
    const out = lines.join('\n');
    expect(out).toMatch(/cookies sent: lang, PHPSESSID\(fp [0-9a-f]{8}\)/);
    expect(out).toMatch(/server error event: \{"name":"GravityZoneNxError"/);
    expect(out).toMatch(/disconnect reason: io server disconnect/);
    expect(out).toMatch(/30 ms < 42\["error"/);
    expect(out).not.toContain('abc-echo');
    expect(out).not.toContain('tok-0123456789abcdef');
    // second probe, same state: nothing new
    expect(lines.filter(l => l.includes('frames (')).length).toBe(1);
  });
});

describe('503 body: readiness and operator action', () => {
  const base: RemoteShellReadiness = { ok: false, checkedAt: '2026-11-06T00:00:00Z', host: 'wbs.example', connectMs: null, reason: 'unknown', error: 'x', serverError: null, durationMs: 5 };
  it.each([
    ['not-logged-in', /POST \/api\/auth/],
    ['no-ws-url', /BITDEFENDER_WS_URL/],
    ['connect-failed', /reach wbs\.example/],
    ['auth-rejected', /Log in again .*probe lines in the service log/],
    ['unknown', /\[REMOTE-SHELL\] lines/],
  ] as const)('%s has an action that ends with re-probe and retry', (reason, re) => {
    const a = operatorAction({ ...base, reason });
    expect(a).toMatch(re);
    expect(a).toMatch(/POST \/api\/queue\/remote-shell\/check.*retry the request\.$/);
  });

  it('no action when ready; a first-probe hint when no probe ran', () => {
    expect(operatorAction({ ...base, ok: true, reason: 'ok' })).toBeNull();
    expect(operatorAction(null)).toMatch(/first probe/);
  });

  it('builds the shared body and recognises the error by shape', () => {
    const err = new RemoteShellUnavailableError({ ...base, reason: 'auth-rejected', error: 'Authentication failed (code 23)' });
    expect(isRemoteShellUnavailable(err)).toBe(true);
    expect(isRemoteShellUnavailable({ status: 503, code: 'other' })).toBe(false);
    expect(isRemoteShellUnavailable(null)).toBe(false);
    expect(unavailableBody(err.message, err.readiness)).toEqual({
      error: err.message, code: 'remote_shell_unavailable', remoteShell: err.readiness,
      action: expect.stringMatching(/Log in again/), statusPage: '/dashboard/status',
    });
  });

  it('logs one redacted warn line', () => {
    const prev = process.env.BITDEFENDER_PASSWORD;
    process.env.BITDEFENDER_PASSWORD = 'S3cretPassw0rd!';
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      logUnavailable('POST /x', unavailableBody('Remote shell unavailable: S3cretPassw0rd! leaked', { ...base, reason: 'auth-rejected' }));
      expect(warn).toHaveBeenCalledTimes(1);
      const line = String(warn.mock.calls[0][0]);
      expect(line).toMatch(/POST \/x refused \(503 remote_shell_unavailable\).*reason=auth-rejected.*action: Log in again/);
      expect(line).not.toContain('S3cretPassw0rd!');
    } finally {
      warn.mockRestore();
      if (prev === undefined) delete process.env.BITDEFENDER_PASSWORD; else process.env.BITDEFENDER_PASSWORD = prev;
    }
  });
});
