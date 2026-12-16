/**
 * Status transition -> notification mail: ready / failed / expired, no email, idempotency
 * across a restart, retry + mail_failed, and the admin mail routes.
 */
import express from 'express';
import request from 'supertest';
import { DashboardStore, type FileRequest } from '../../src/dashboard/store.js';
import { syncAll } from '../../src/dashboard/sync.js';
import type { FileQueuePort, QueueJobSnapshot } from '../../src/dashboard/queue-port.js';
import { createDashboardApiRouter } from '../../src/dashboard/routes.js';
import { registerDashboard } from '../../src/dashboard/index.js';
import { Mailer, readMailConfig } from '../../src/notify/mailer.js';
import { RequestNotifier, buildRequestMail, requestLink } from '../../src/notify/notifications.js';

interface Sent { to: string; bcc?: string; subject: string; text: string; html: string }

class RecordingTransport {
  sent: Sent[] = [];
  constructor(public failures = 0) {}
  async sendMail(m: Sent) {
    if (this.failures > 0) {
      this.failures--;
      throw new Error('421 relay busy');
    }
    this.sent.push(m);
    return { messageId: `<m${this.sent.length}@test>` };
  }
}

class Port implements FileQueuePort {
  jobs = new Map<string, QueueJobSnapshot>();
  async submit() { return { jobId: 'x' }; }
  async get(id: string) { return this.jobs.get(id) ?? null; }
  async cancel() { return false; }
  async content() { return null; }
}

const ENV = { MAIL_ENABLED: 'true', SMTP_SERVER: 'relay.test', EMAIL_FROM_ADDRESS: 'BitDefender Helper tool <bd@example.org>', MAIL_BASE_URL: 'https://bdhelper.example.org', MAIL_BCC: 'ops@example.org' };

function mailer(t: RecordingTransport, env: NodeJS.ProcessEnv = ENV): Mailer {
  return new Mailer(readMailConfig(env), t as never);
}

async function newRequest(store: DashboardStore, over: Partial<FileRequest> = {}): Promise<FileRequest> {
  return store.createRequest({
    hostQuery: 'DESKTOP-01', hostname: 'DESKTOP-01', endpointId: 'ep-1', deviceOnlineAtSubmit: false,
    filePath: 'C:\\Users\\jdoe\\Desktop\\<evil>.docx', reason: 'INC-42', requestedByUsername: 'jdoe', requestedByName: 'Jane Doe',
    requestedByEmail: 'jdoe@example.org', status: 'queued', queueJobId: 'job-1', ...over,
  });
}

describe('request notifications', () => {
  let store: DashboardStore;
  let port: Port;
  let transport: RecordingTransport;
  let notifier: RequestNotifier;
  const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
  const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);

  beforeEach(async () => {
    log.mockClear();
    warn.mockClear();
    store = new DashboardStore(':memory:');
    await store.ready;
    port = new Port();
    transport = new RecordingTransport();
    notifier = new RequestNotifier({ store, mailer: mailer(transport), archivePassword: 'infected', retentionDays: 14, backoffMs: 0 });
    notifier.attach();
  });

  afterEach(async () => {
    await notifier.idle();
    notifier.detach();
    await store.close();
  });

  afterAll(() => {
    log.mockRestore();
    warn.mockRestore();
  });

  it('mails the requester once when the request becomes ready (sync loop path)', async () => {
    const fr = await newRequest(store);
    port.jobs.set('job-1', { status: 'completed', attempts: 1, fileSize: 2048, contentExpiresAt: '2026-11-20T10:00:00.000Z' });
    expect(await syncAll(store, port)).toBe(1);
    await notifier.idle();
    expect(transport.sent).toHaveLength(1);
    const m = transport.sent[0];
    expect(m.to).toBe('jdoe@example.org');
    expect(m.bcc).toBe('ops@example.org');
    expect(m.subject).toBe('[bdhelper] File ready: DESKTOP-01 <evil>.docx');
    expect(m.text).toContain('C:\\Users\\jdoe\\Desktop\\<evil>.docx');
    expect(m.text).toContain('2.0 KiB (2048 bytes)');
    expect(m.text).toContain('password: infected');
    expect(m.text).toContain('2026-11-20 10:00 UTC');
    expect(m.text).toContain(`https://bdhelper.example.org/dashboard/requests/${fr.id}`);
    expect(m.html).toContain('&lt;evil&gt;.docx');
    expect(m.html).not.toContain('<evil>');
    expect(m.html).not.toMatch(/<img|<link|<script|src=/i);
    const events = await store.listEvents(fr.id);
    expect(events.filter(e => e.type === 'notified')).toEqual([
      expect.objectContaining({ actorUsername: 'system', detail: expect.objectContaining({ status: 'ready', channel: 'mail', attempt: 1, messageId: '<m1@test>' }) }),
    ]);
    // a later ready-sync (or another status write) does not resend
    await store.updateRequest(fr.id, { status: 'ready' });
    await notifier.idle();
    expect(transport.sent).toHaveLength(1);
  });

  it('never blocks the status update on SMTP', async () => {
    let release: (() => void) | null = null;
    const slow = { sendMail: () => new Promise(resolve => { release = () => resolve({ messageId: 'x' }); }) };
    notifier.detach();
    notifier = new RequestNotifier({ store, mailer: new Mailer(readMailConfig(ENV), slow as never), archivePassword: 'infected', retentionDays: 14, backoffMs: 0 });
    notifier.attach();
    const fr = await newRequest(store);
    port.jobs.set('job-1', { status: 'completed', attempts: 1 });
    await syncAll(store, port); // returns although the send is still pending
    expect((await store.getRequest(fr.id))?.status).toBe('ready');
    // Release the send once it has started (one setImmediate was not always enough on a loaded CI runner:
    // release was still the no-op and idle() waited forever)
    for (let i = 0; i < 200 && !release; i++) await new Promise(r => setTimeout(r, 10));
    expect(release).not.toBeNull();
    (release as unknown as () => void)();
    await notifier.idle();
    expect((await store.listEvents(fr.id)).some(e => e.type === 'notified')).toBe(true);
  });

  it('mails failed and expired requests with the reason', async () => {
    const a = await newRequest(store, { queueJobId: 'job-a' });
    const b = await newRequest(store, { queueJobId: 'job-b' });
    port.jobs.set('job-a', { status: 'failed', attempts: 1, error: 'File not found' });
    port.jobs.set('job-b', { status: 'expired', attempts: 9, error: 'host offline' });
    await syncAll(store, port);
    await notifier.idle();
    const byId = (id: string) => transport.sent.find(m => m.text.includes(id))!;
    expect(byId(a.id).subject).toBe('[bdhelper] File request failed: DESKTOP-01 <evil>.docx');
    expect(byId(a.id).text).toMatch(/Reason:\s+File not found/);
    expect(byId(b.id).subject).toContain('File request expired');
    expect(byId(b.id).text).toMatch(/Reason:\s+host offline/);
    expect(byId(b.id).text).not.toContain('password');
  });

  it('does not mail cancelled / evicted / in-progress transitions', async () => {
    const fr = await newRequest(store);
    port.jobs.set('job-1', { status: 'processing', attempts: 1 });
    await syncAll(store, port);
    await store.updateRequest(fr.id, { status: 'cancelled' });
    await notifier.idle();
    expect(transport.sent).toHaveLength(0);
  });

  it('skips a request without email with a log line (no event, no mail)', async () => {
    const fr = await newRequest(store, { requestedByEmail: null });
    port.jobs.set('job-1', { status: 'completed', attempts: 1 });
    await syncAll(store, port);
    await notifier.idle();
    expect(transport.sent).toHaveLength(0);
    expect(log.mock.calls.flat().join('\n')).toContain(`request ${fr.id} is ready: no requester email, notification skipped`);
    expect((await store.listEvents(fr.id)).some(e => e.type === 'notified' || e.type === 'mail_failed')).toBe(false);
  });

  it('retries with backoff and records mail_failed after 3 attempts', async () => {
    transport.failures = 5;
    const fr = await newRequest(store);
    port.jobs.set('job-1', { status: 'completed', attempts: 1 });
    await syncAll(store, port);
    await notifier.idle();
    expect(transport.sent).toHaveLength(0);
    const failed = (await store.listEvents(fr.id)).filter(e => e.type === 'mail_failed');
    expect(failed).toEqual([expect.objectContaining({ detail: { status: 'ready', attempts: 3, error: '421 relay busy' } })]);
    expect(warn.mock.calls.flat().join('\n')).toContain(`request ${fr.id} (ready) attempt 3/3 failed`);
    expect(warn.mock.calls.flat().join('\n')).not.toContain('jdoe@example.org');
  });

  it('succeeds on a retry', async () => {
    transport.failures = 1;
    const fr = await newRequest(store);
    port.jobs.set('job-1', { status: 'completed', attempts: 1 });
    await syncAll(store, port);
    await notifier.idle();
    expect(transport.sent).toHaveLength(1);
    expect((await store.listEvents(fr.id)).find(e => e.type === 'notified')?.detail).toMatchObject({ attempt: 2 });
  });

  it('restart: catch-up mails what was missed, never what was already notified or failed', async () => {
    notifier.detach(); // "process down": the transitions happen without a listener
    const done = await newRequest(store, { queueJobId: 'j1' });
    const missed = await newRequest(store, { queueJobId: 'j2' });
    const gaveUp = await newRequest(store, { queueJobId: 'j3' });
    const old = await newRequest(store, { queueJobId: 'j4' });
    for (const j of ['j1', 'j2', 'j3', 'j4']) port.jobs.set(j, { status: 'completed', attempts: 1 });
    await syncAll(store, port);
    await store.addEvent(done.id, 'notified', 'system', { status: 'ready' });
    await store.addEvent(gaveUp.id, 'mail_failed', 'system', { status: 'ready', attempts: 3 });
    await store.updateRequest(old.id, { completedAt: '2020-01-01T00:00:00.000Z' });

    const restarted = new RequestNotifier({ store, mailer: mailer(transport), archivePassword: 'infected', retentionDays: 14, backoffMs: 0 });
    expect(await restarted.catchUp()).toBe(1);
    expect(transport.sent.map(m => m.text.includes(missed.id))).toEqual([true]);
    expect(await restarted.catchUp()).toBe(0); // a second restart sends nothing
    expect(transport.sent).toHaveLength(1);
  });

  it('disabled mailer: nothing is sent and nothing recorded', async () => {
    notifier.detach();
    notifier = new RequestNotifier({ store, mailer: mailer(transport, { ...ENV, MAIL_ENABLED: 'false' }), archivePassword: 'infected', retentionDays: 14, backoffMs: 0 });
    notifier.attach();
    const fr = await newRequest(store);
    port.jobs.set('job-1', { status: 'completed', attempts: 1 });
    await syncAll(store, port);
    await notifier.idle();
    expect(transport.sent).toHaveLength(0);
    expect((await store.listEvents(fr.id)).map(e => e.type)).toEqual(['status_changed']);
  });
});

describe('buildRequestMail', () => {
  const base: FileRequest = {
    id: 'r-1', hostQuery: 'H', hostname: 'HOST', endpointId: 'e', deviceOnlineAtSubmit: true, filePath: '/home/u/x.log', reason: null,
    requestedByUsername: 'u', requestedByName: null, requestedByEmail: 'u@example.org', createdAt: '2026-11-01T08:00:00.000Z',
    updatedAt: '2026-11-01T09:00:00.000Z', status: 'ready', queueJobId: 'j', attempts: 1, nextAttemptAt: null, lastError: null,
    fileSize: 10, completedAt: '2026-11-01T09:00:00.000Z', downloadedByUsername: null, downloadedAt: null, downloadCount: 0,
    fileName: null, contentType: null, contentEvictedAt: null, evictReason: null, contentExpiresAt: null,
  };

  it('derives the deadline from STORAGE_RETENTION_DAYS, says "no password" / "no age limit", omits the link without MAIL_BASE_URL', () => {
    const m = buildRequestMail(base, { baseUrl: '', archivePassword: '', retentionDays: 14 });
    expect(m.text).toContain('2026-11-15 09:00 UTC');
    expect(m.text).toContain('ZIP archive without a password');
    expect(m.text).not.toContain('http');
    expect(buildRequestMail(base, { baseUrl: '', archivePassword: 'x', retentionDays: null }).text).toContain('no age limit');
    expect(requestLink('https://h', 'a b')).toBe('https://h/dashboard/requests/a%20b');
  });
});

describe('mail routes', () => {
  const admin = { 'X-Authentik-Username': 'boss', 'X-Authentik-Email': 'boss@example.org', 'X-Authentik-Groups': 'edr-admins' };
  const analyst = { 'X-Authentik-Username': 'jdoe', 'X-Authentik-Email': 'jdoe@example.org', 'X-Authentik-Groups': 'edr-users' };
  let store: DashboardStore;

  beforeEach(async () => {
    store = new DashboardStore(':memory:');
    await store.ready;
  });
  afterEach(() => store.close());

  function app(m: Mailer, mailTestRateLimit?: { max: number; windowMs: number }) {
    const a = express();
    a.use('/dashboard/api', createDashboardApiRouter({ store, port: new Port(), lookup: async () => [], mailer: m, mailTestRateLimit }));
    return a;
  }

  it('GET /mail: admin only, no secrets', async () => {
    const m = new Mailer(readMailConfig({ ...ENV, SMTP_USER_NAME: 'u', SMTP_PASSWORD: 'pw-secret-1', SMTP_AUTHENTICATION: 'login' }), new RecordingTransport() as never);
    const a = app(m);
    expect((await request(a).get('/dashboard/api/mail').set(analyst)).status).toBe(403);
    const res = await request(a).get('/dashboard/api/mail').set(admin);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      enabled: true, enabledSetting: 'true', configured: true, host: 'relay.test', port: 25, secure: false, startTlsAuto: true, tlsInsecure: false,
      authentication: 'login', hasUser: true, domain: null, from: 'BitDefender Helper tool <bd@example.org>',
      baseUrl: 'https://bdhelper.example.org', bcc: true, warnings: [], lastSend: null,
    });
    expect(JSON.stringify(res.body)).not.toContain('pw-secret-1');
  });

  it('POST /mail/test sends to the caller, without bcc, and updates lastSend', async () => {
    const t = new RecordingTransport();
    const a = app(new Mailer(readMailConfig({ ...ENV, MAIL_ENABLED: 'false' }), t as never));
    expect((await request(a).post('/dashboard/api/mail/test').set(analyst)).status).toBe(403);
    const res = await request(a).post('/dashboard/api/mail/test').set(admin);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ ok: true, to: 'boss@example.org', mail: { enabled: false, lastSend: { ok: true, error: null } } });
    expect(t.sent).toEqual([expect.objectContaining({ to: 'boss@example.org', subject: '[bdhelper] Test mail' })]);
    expect(t.sent[0].bcc).toBeUndefined();
    expect((await request(a).get('/dashboard/api/mail').set(admin)).body.lastSend.ok).toBe(true);
  });

  it('POST /mail/test: 400 without an email, 409 without a relay, 502 when the relay refuses', async () => {
    const ok = app(new Mailer(readMailConfig(ENV), new RecordingTransport() as never));
    const noEmail = await request(ok).post('/dashboard/api/mail/test').set({ ...admin, 'X-Authentik-Email': '' });
    expect(noEmail.status).toBe(400);
    expect(noEmail.body.code).toBe('no_email');
    const none = await request(app(new Mailer(readMailConfig({})))).post('/dashboard/api/mail/test').set(admin);
    expect(none.status).toBe(409);
    expect(none.body.code).toBe('mail_not_configured');
    const refused = await request(app(new Mailer(readMailConfig(ENV), new RecordingTransport(1) as never))).post('/dashboard/api/mail/test').set(admin);
    expect(refused.status).toBe(502);
    expect(refused.body).toMatchObject({ ok: false, error: '421 relay busy', mail: { lastSend: { ok: false, error: '421 relay busy' } } });
  });

  it('POST /mail/test: body to overrides the caller, is validated (one plain address), and is logged with the result', async () => {
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      const t = new RecordingTransport();
      const a = app(new Mailer(readMailConfig(ENV), t as never));
      const res = await request(a).post('/dashboard/api/mail/test').set(admin).send({ to: ' other@example.org ' });
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({ ok: true, to: 'other@example.org', from: 'BitDefender Helper tool <bd@example.org>', notificationsOn: true, hint: null, messageId: '<m1@test>' });
      expect(typeof res.body.durationMs).toBe('number');
      expect(t.sent[0].to).toBe('other@example.org');
      expect(t.sent[0].text).toContain('Relay: relay.test:25');
      const lines = log.mock.calls.map(c => String(c[0])).filter(l => l.startsWith('[mail] test mail'));
      expect(lines).toEqual([
        expect.stringMatching(/^\[mail\] test mail by boss to other@example\.org via relay\.test:25 \(auth none, from bd@example\.org\)$/),
        expect.stringMatching(/^\[mail\] test mail by boss to other@example\.org: accepted in \d+ ms <m1@test>$/),
      ]);
      for (const bad of ['a@b', 'two@example.org, three@example.org', 'Name <x@example.org>', 'x@-bad.org', 'x@example..org', 'no-at.example.org', `${'a'.repeat(250)}@example.org`]) {
        const r = await request(a).post('/dashboard/api/mail/test').set(admin).send({ to: bad });
        expect([bad, r.status, r.body.code]).toEqual([bad, 400, 'invalid_recipient']);
      }
      expect((await request(a).post('/dashboard/api/mail/test').set(admin).send({ to: 42 })).body.code).toBe('invalid_recipient');
      expect(t.sent).toHaveLength(1);
      // An admin without an SSO address can still name a recipient.
      expect((await request(a).post('/dashboard/api/mail/test').set({ ...admin, 'X-Authentik-Email': '' }).send({ to: 'x@example.org' })).status).toBe(200);
    } finally {
      log.mockRestore();
    }
  });

  it('POST /mail/test works with MAIL_ENABLED=false and reports SMTP errors with code, step and hint (logged)', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      const refusing = { sendMail: async () => { throw Object.assign(new Error('Mail command failed: 553 5.7.1 Sender address rejected'), { code: 'EENVELOPE', command: 'MAIL FROM', responseCode: 553 }); } };
      const a = app(new Mailer(readMailConfig({ ...ENV, MAIL_ENABLED: 'false' }), refusing as never));
      const res = await request(a).post('/dashboard/api/mail/test').set(admin);
      expect(res.status).toBe(502);
      expect(res.body).toMatchObject({ ok: false, code: 'EENVELOPE', command: 'MAIL FROM', responseCode: 553, notificationsOn: false, to: 'boss@example.org' });
      expect(res.body.hint).toContain('Sender rejected');
      expect(warn.mock.calls.map(c => String(c[0]))).toEqual([expect.stringMatching(/^\[mail\] test mail by boss to boss@example\.org: FAILED after \d+ ms \[EENVELOPE\/MAIL FROM\]: .*553.* \| hint: Sender rejected/)]);
    } finally {
      warn.mockRestore();
      log.mockRestore();
    }
  });

  it('POST /mail/test is rate limited per admin (429 + Retry-After) and admin-only', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      const t = new RecordingTransport();
      const a = app(new Mailer(readMailConfig(ENV), t as never), { max: 2, windowMs: 60_000 });
      expect((await request(a).post('/dashboard/api/mail/test').set(analyst).send({ to: 'x@example.org' })).status).toBe(403);
      expect((await request(a).post('/dashboard/api/mail/test').set(admin)).status).toBe(200);
      expect((await request(a).post('/dashboard/api/mail/test').set(admin)).status).toBe(200);
      const limited = await request(a).post('/dashboard/api/mail/test').set(admin);
      expect(limited.status).toBe(429);
      expect(limited.body.code).toBe('rate_limited');
      expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
      // invalid input does not use up a slot; another admin has their own budget
      const other = { ...admin, 'X-Authentik-Username': 'boss2', 'X-Authentik-Email': 'boss2@example.org' };
      expect((await request(a).post('/dashboard/api/mail/test').set(other).send({ to: 'bad' })).status).toBe(400);
      expect((await request(a).post('/dashboard/api/mail/test').set(other)).status).toBe(200);
      expect((await request(a).post('/dashboard/api/mail/test').set(other)).status).toBe(200);
      expect(t.sent).toHaveLength(4);
    } finally {
      warn.mockRestore();
      log.mockRestore();
    }
  });

  it('GET /status: admins get the mail block, others only enabled', async () => {
    const a = app(new Mailer(readMailConfig(ENV), new RecordingTransport() as never));
    expect((await request(a).get('/dashboard/api/status').set(admin)).body.mail).toMatchObject({ enabled: true, host: 'relay.test' });
    expect((await request(a).get('/dashboard/api/status').set(analyst)).body.mail).toEqual({ enabled: true });
  });
});

describe('registerDashboard mail wiring', () => {
  it('attaches the notifier when mail is enabled and catches up at start', async () => {
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const t = new RecordingTransport();
    const port = new Port();
    const handle = registerDashboard(express(), {
      port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false,
      mailer: new Mailer(readMailConfig(ENV), t as never), mailBackoffMs: 0, archivePassword: 'infected',
    });
    try {
      await handle.ready;
      const fr = await newRequest(handle.store);
      port.jobs.set('job-1', { status: 'failed', attempts: 1, error: 'Access denied' });
      await syncAll(handle.store, port);
      await handle.notifier.idle();
      expect(t.sent).toHaveLength(1);
      expect(t.sent[0].text).toContain(fr.id);
    } finally {
      await handle.notifier.idle();
      await handle.stop();
      log.mockRestore();
    }
  });
});
