/**
 * SMTP mailer: env parsing (SMTP_* names), transport options, send via nodemailer's jsonTransport.
 */
import { createTransport } from 'nodemailer';
import fs from 'fs';
import os from 'os';
import path from 'path';
import net from 'net';
import { Mailer, readMailConfig, transportOptions, mailErrorHint, addressOf, DEFAULT_FROM, smtpConsoleLogger } from '../../src/notify/mailer.js';
import { Redactor } from '../../src/diagnostics/redact.js';
import { loadSecretFiles } from '../../src/server/secret-env.js';

describe('readMailConfig', () => {
  it('defaults: off, port 25, STARTTLS auto, no auth, [bdhelper] prefix', () => {
    const c = readMailConfig({});
    expect(c).toMatchObject({
      enabled: false, enabledSetting: 'unset', host: '', port: 25, secure: false, startTlsAuto: true, authentication: 'none',
      tlsInsecure: false, from: DEFAULT_FROM, baseUrl: '', bcc: '', subjectPrefix: '[bdhelper]',
    });
  });

  it('reads the SMTP_* names (a Swarm postfix block)', () => {
    const c = readMailConfig({
      MAIL_ENABLED: 'true', SMTP_SERVER: 'postfix', SMTP_PORT: '25', SMTP_AUTHENTICATION: 'none',
      SMTP_ENABLE_STARTTLS_AUTO: 'false', SMTP_DOMAIN: 'mail.example.org',
      EMAIL_FROM_ADDRESS: 'BitDefender Helper tool <soc@example.org>', MAIL_BASE_URL: 'https://bdhelper.example.org/',
      MAIL_BCC: 'ops@example.org', MAIL_SUBJECT_PREFIX: '[edr]',
    });
    expect(c).toMatchObject({
      enabled: true, host: 'postfix', port: 25, startTlsAuto: false, authentication: 'none', domain: 'mail.example.org',
      from: 'BitDefender Helper tool <soc@example.org>', baseUrl: 'https://bdhelper.example.org', bcc: 'ops@example.org', subjectPrefix: '[edr]',
    });
    const t = transportOptions(c);
    expect(t).toMatchObject({ host: 'postfix', port: 25, secure: false, ignoreTLS: true, name: 'mail.example.org' });
    expect(t.auth).toBeUndefined();
    expect(t.tls).toBeUndefined();
  });

  it('port 465 implies implicit TLS; SMTP_TLS_INSECURE opts out of verification', () => {
    const c = readMailConfig({ SMTP_SERVER: 'smtp', SMTP_PORT: '465', SMTP_USER_NAME: 'u', SMTP_PASSWORD: 'p4ss', SMTP_AUTHENTICATION: 'login', SMTP_TLS_INSECURE: 'true' });
    expect(c.secure).toBe(true);
    expect(c.authentication).toBe('login');
    expect(transportOptions(c)).toMatchObject({ secure: true, ignoreTLS: false, auth: { user: 'u', pass: 'p4ss' }, tls: { rejectUnauthorized: false } });
    expect(transportOptions(readMailConfig({ SMTP_SERVER: 's', SMTP_USER_NAME: 'u', SMTP_AUTHENTICATION: 'none' })).auth).toBeUndefined();
    expect(readMailConfig({ SMTP_PORT: 'nope' }).port).toBe(25);
  });

  it('a postfix block pasted verbatim (YAML numbers arrive as strings) works without MAIL_ENABLED', () => {
    // The values of a typical stack's "SMTP" block.
    const env = {
      SMTP_SERVER: 'postfix', SMTP_PORT: '25', SMTP_AUTHENTICATION: 'none', SMTP_ENABLE_STARTTLS_AUTO: 'false',
      SMTP_DOMAIN: 'mail.example.org', EMAIL_FROM_ADDRESS: 'SOC-MAILBOX@example.org', SMTP_USER_NAME: '', SMTP_PASSWORD: '',
    };
    const c = readMailConfig(env);
    expect(c).toMatchObject({ enabled: true, enabledSetting: 'unset', host: 'postfix', port: 25, authentication: 'none', from: 'SOC-MAILBOX@example.org', warnings: [] });
    const t = transportOptions(c);
    expect(t).toMatchObject({ host: 'postfix', port: 25, secure: false, ignoreTLS: true, name: 'mail.example.org', connectionTimeout: 15000, greetingTimeout: 15000, socketTimeout: 60000 });
    expect(t.auth).toBeUndefined();
    expect(new Mailer(c).enabled).toBe(true);
    // MAIL_ENABLED=false keeps the relay (test mails) but no notifications.
    const off = new Mailer(readMailConfig({ ...env, MAIL_ENABLED: 'false' }));
    expect([off.enabled, off.configured, off.status().enabledSetting]).toEqual([false, true, 'false']);
  });

  it('booleans, port and timeouts are read as documented', () => {
    for (const v of ['true', 'TRUE', '1', 'yes', 'on', ' On ']) expect(readMailConfig({ SMTP_TLS_INSECURE: v }).tlsInsecure).toBe(true);
    for (const v of ['false', '0', 'no', 'off', 'nope']) expect(readMailConfig({ SMTP_ENABLE_STARTTLS_AUTO: v }).startTlsAuto).toBe(false);
    expect(readMailConfig({ SMTP_ENABLE_STARTTLS_AUTO: '' }).startTlsAuto).toBe(true);
    const bad = readMailConfig({ SMTP_SERVER: 'r', EMAIL_FROM_ADDRESS: 'a@example.org', SMTP_PORT: '25abc', SMTP_SOCKET_TIMEOUT_MS: '15m' });
    expect(bad.port).toBe(25);
    expect(bad.socketTimeoutMs).toBe(60000);
    expect(bad.warnings).toEqual([expect.stringContaining('SMTP_PORT="25abc"'), expect.stringContaining('SMTP_SOCKET_TIMEOUT_MS="15m"')]);
    expect(readMailConfig({ SMTP_CONNECTION_TIMEOUT_MS: '5000' }).connectionTimeoutMs).toBe(5000);
    expect(readMailConfig({ SMTP_PORT: '587' }).port).toBe(587);
  });

  it('SMTP_AUTHENTICATION gates auth: default none, anything else + a user authenticates', () => {
    const t = (env: NodeJS.ProcessEnv) => transportOptions(readMailConfig({ SMTP_SERVER: 's', SMTP_USER_NAME: 'u', SMTP_PASSWORD: 'p', ...env }));
    for (const auth of ['plain', 'LOGIN', 'cram_md5']) {
      expect(t({ SMTP_AUTHENTICATION: auth })).toMatchObject({ auth: { user: 'u', pass: 'p' } });
      expect(t({ SMTP_AUTHENTICATION: auth }).authMethod).toBeUndefined(); // nodemailer picks what the relay offers
    }
    expect(t({}).auth).toBeUndefined();
    expect(readMailConfig({ SMTP_SERVER: 's', SMTP_USER_NAME: 'u', EMAIL_FROM_ADDRESS: 'a@b.org' }).warnings).toEqual([expect.stringContaining('SMTP_AUTHENTICATION is none')]);
    expect(readMailConfig({ SMTP_SERVER: 's', SMTP_AUTHENTICATION: 'login', EMAIL_FROM_ADDRESS: 'a@b.org' }).warnings).toEqual([expect.stringContaining('SMTP_USER_NAME is empty')]);
  });

  it('warns when the from address is the default or MAIL_ENABLED=true has no relay', () => {
    expect(readMailConfig({ SMTP_SERVER: 'r' }).warnings).toEqual([expect.stringContaining('EMAIL_FROM_ADDRESS is not set')]);
    const c = readMailConfig({ MAIL_ENABLED: 'true' });
    expect(c.enabled).toBe(true);
    expect(new Mailer(c).enabled).toBe(false);
    expect(c.warnings).toEqual([expect.stringContaining('SMTP_SERVER is not set')]);
    expect(addressOf('BitDefender Helper tool <bd@example.org>')).toBe('bd@example.org');
    expect(addressOf('bd@example.org')).toBe('bd@example.org');
  });

  it('SMTP_PASSWORD as a file path anywhere (Docker secret); a missing file counts as unset', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mail-pw-'));
    const f = path.join(dir, 'pw');
    fs.writeFileSync(f, '  file-pw \n');
    expect(readMailConfig({ SMTP_PASSWORD: f }, undefined, new Set()).password).toBe('file-pw');
    const missing = readMailConfig({ SMTP_PASSWORD: path.join(dir, 'nope') }, undefined, new Set());
    expect(missing.password).toBe('');
    expect(missing.warnings).toEqual([expect.stringContaining('treated as unset')]);
    expect(JSON.stringify(missing.warnings)).not.toContain(dir);
    expect(readMailConfig({ SMTP_PASSWORD: 'plain-pw' }).password).toBe('plain-pw');
    // A secret file's contents that start with "/" (already expanded at startup) are not read again as a path.
    expect(readMailConfig({ SMTP_PASSWORD: '/starts-with-slash' }, () => null, new Set(['SMTP_PASSWORD'])).password).toBe('/starts-with-slash');
  });

  it('SMTP_PASSWORD follows the value-is-path secret convention', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mail-secrets-'));
    fs.writeFileSync(path.join(dir, 'BDHELPER_SMTP_PASSWORD'), 's3cret-pw\n');
    const env: NodeJS.ProcessEnv = { SMTP_PASSWORD: path.join(dir, 'BDHELPER_SMTP_PASSWORD') };
    loadSecretFiles(env, dir);
    expect(readMailConfig(env).password).toBe('s3cret-pw');
  });
});

describe('Mailer', () => {
  const cfg = (over: Partial<ReturnType<typeof readMailConfig>> = {}) => ({
    ...readMailConfig({ MAIL_ENABLED: 'true', SMTP_SERVER: 'relay', EMAIL_FROM_ADDRESS: 'BitDefender Helper tool <bd@example.org>', MAIL_BCC: 'ops@example.org' }),
    ...over,
  });

  it('sends through the transport with prefix, bcc and auto-submitted header; records lastSend', async () => {
    const m = new Mailer(cfg(), createTransport({ jsonTransport: true }));
    expect(m.lastSend).toBeNull();
    const r = await m.send({ to: 'jdoe@example.org', subject: 'Hello', text: 'plain', html: '<p>html</p>', bcc: true });
    expect(r.ok).toBe(true);
    expect(m.lastSend).toMatchObject({ ok: true, error: null });
    const transport = createTransport({ jsonTransport: true });
    const sent = new Mailer(cfg(), transport);
    const spy = jest.spyOn(transport, 'sendMail');
    await sent.send({ to: 'a@example.org', subject: 'S', text: 't', html: 'h', bcc: true });
    const info = await (spy.mock.results[0].value as Promise<{ message: string }>);
    const msg = JSON.parse(info.message);
    expect(msg.subject).toBe('[bdhelper] S');
    expect(msg.from).toEqual({ address: 'bd@example.org', name: 'BitDefender Helper tool' });
    expect(msg.bcc).toEqual([{ address: 'ops@example.org', name: '' }]);
    expect(msg.headers['Auto-Submitted']).toBe('auto-generated');
    expect(msg.attachments ?? []).toEqual([]);
  });

  it('no bcc unless asked (test mails)', async () => {
    const transport = createTransport({ jsonTransport: true });
    const spy = jest.spyOn(transport, 'sendMail');
    await new Mailer(cfg(), transport).send({ to: 'a@example.org', subject: 'S', text: 't', html: 'h' });
    const msg = JSON.parse((await (spy.mock.results[0].value as Promise<{ message: string }>)).message);
    expect(msg.bcc).toBeUndefined();
  });

  it('never throws: transport errors become {ok:false,error} with the password redacted', async () => {
    const failing = { sendMail: async () => { throw new Error('535 auth failed for hunter2-pw'); } };
    const m = new Mailer(cfg({ password: 'hunter2-pw' }), failing as never);
    const r = await m.send({ to: 'a@example.org', subject: 's', text: 't', html: 'h' });
    expect(r.ok).toBe(false);
    expect(r.error).toContain('535 auth failed');
    expect(r.error).not.toContain('hunter2-pw');
    expect(m.status().lastSend).toMatchObject({ ok: false });
  });

  it('enabled needs a relay and MAIL_ENABLED not false; status() carries no secrets', async () => {
    expect(new Mailer(readMailConfig({ SMTP_SERVER: 'relay' })).enabled).toBe(true);
    expect(new Mailer(readMailConfig({ SMTP_SERVER: 'relay', MAIL_ENABLED: 'false' })).enabled).toBe(false);
    expect(new Mailer(readMailConfig({ SMTP_SERVER: 'relay' })).configured).toBe(true);
    expect(new Mailer(readMailConfig({ MAIL_ENABLED: 'true' })).enabled).toBe(false);
    const m = new Mailer(readMailConfig({ MAIL_ENABLED: 'true', SMTP_SERVER: 'relay', SMTP_USER_NAME: 'u', SMTP_PASSWORD: 'topsecret', SMTP_AUTHENTICATION: 'login' }));
    expect(m.enabled).toBe(true);
    const st = m.status();
    expect(st).toMatchObject({ enabled: true, configured: true, host: 'relay', port: 25, authentication: 'login', hasUser: true, lastSend: null });
    expect(JSON.stringify(st)).not.toContain('topsecret');
    expect(JSON.stringify(st)).not.toContain('"u"');
    const none = new Mailer(readMailConfig({}));
    expect(await none.send({ to: 'a@example.org', subject: 's', text: 't', html: 'h' })).toEqual({ ok: false, error: 'SMTP_SERVER is not set' });
  });
});

describe('send results and hints', () => {
  const cfg = { host: 'postfix', port: 25, from: 'Helper <bd@example.org>' };
  const fail = (props: Record<string, unknown>, message = 'boom') => {
    const e = Object.assign(new Error(message), props);
    return new Mailer(readMailConfig({ SMTP_SERVER: 'postfix', EMAIL_FROM_ADDRESS: 'bd@example.org' }), { sendMail: async () => { throw e; } } as never)
      .send({ to: 'a@example.org', subject: 's', text: 't', html: 'h' });
  };

  it('success carries the relay reply and accepted/rejected lists', async () => {
    const t = { sendMail: async () => ({ messageId: '<x@y>', response: '250 2.0.0 Ok: queued as 4F1A2', accepted: ['a@example.org'], rejected: [] }) };
    const r = await new Mailer(readMailConfig({ SMTP_SERVER: 'postfix' }), t as never).send({ to: 'a@example.org', subject: 's', text: 't', html: 'h' });
    expect(r).toEqual({ ok: true, messageId: '<x@y>', response: '250 2.0.0 Ok: queued as 4F1A2', accepted: ['a@example.org'], rejected: [] });
    expect(mailErrorHint(r, cfg)).toBeNull();
  });

  it('DNS failure: network not attached', async () => {
    const r = await fail({ code: 'EDNS', originalCode: 'ENOTFOUND', command: 'CONN' }, 'getaddrinfo ENOTFOUND postfix');
    expect(r).toMatchObject({ ok: false, code: 'EDNS', originalCode: 'ENOTFOUND', command: 'CONN' });
    expect(mailErrorHint(r, cfg)).toContain('external overlay network');
  });

  it('connection refused, timeout, TLS, auth', async () => {
    expect(mailErrorHint(await fail({ code: 'ESOCKET', originalCode: 'ECONNREFUSED', command: 'CONN' }), cfg)).toContain('SMTP_PORT');
    expect(mailErrorHint(await fail({ code: 'ETIMEDOUT', command: 'CONN' }), cfg)).toContain('No answer');
    expect(mailErrorHint(await fail({ code: 'ETLS', command: 'STARTTLS' }), cfg)).toContain('SMTP_ENABLE_STARTTLS_AUTO=false');
    expect(mailErrorHint(await fail({ code: 'EAUTH', command: 'AUTH PLAIN', responseCode: 535 }), cfg)).toContain('SMTP_AUTHENTICATION=none');
  });

  it('sender refused (553 at MAIL FROM) says to use a domain the relay serves; RCPT TO refusal; 4xx', async () => {
    const r = await fail({ code: 'EENVELOPE', command: 'MAIL FROM', responseCode: 553, response: '553 5.7.1 <bd@example.org>: Sender address rejected: not owned' });
    expect(r).toMatchObject({ code: 'EENVELOPE', command: 'MAIL FROM', responseCode: 553 });
    expect(mailErrorHint(r, cfg)).toMatch(/Sender rejected: the relay does not accept bd@example\.org .*domains it serves/);
    expect(mailErrorHint(await fail({ code: 'EENVELOPE', command: 'RCPT TO', responseCode: 554 }), cfg)).toContain('Recipient rejected');
    expect(mailErrorHint(await fail({ code: 'EENVELOPE', command: 'DATA', responseCode: 451 }), cfg)).toContain('Temporary');
    expect(mailErrorHint(await fail({}), cfg)).toBeNull();
  });
});

describe('SMTP conversation logging', () => {
  it('prints client and server lines with a [mail] smtp prefix, redacted, and reads MAIL_LOG', () => {
    const lines: string[] = [];
    const log = smtpConsoleLogger(new Redactor(['hunter2secret']), (l: string) => lines.push(l));
    log.debug({ tnx: 'client' }, 'EHLO %s', 'mail.example.org');
    log.debug({ tnx: 'server' }, '250 ok hunter2secret');
    log.error({}, 'Connection refused');
    expect(lines[0]).toBe('[mail] smtp C: EHLO mail.example.org');
    expect(lines[1]).toMatch(/^\[mail\] smtp S: 250 ok /);
    expect(lines[1]).not.toContain('hunter2secret');
    expect(lines[2]).toBe('[mail] smtp ERROR Connection refused');
    expect(readMailConfig({ SMTP_SERVER: 'postfix', MAIL_LOG: 'verbose' } as NodeJS.ProcessEnv, () => null, new Set()).logVerbose).toBe(true);
    expect(readMailConfig({ SMTP_SERVER: 'postfix' } as NodeJS.ProcessEnv, () => null, new Set()).logVerbose).toBe(false);
  });

  it('drops the message chunks nodemailer logs as tnx "message" debug entries, keeps the byte count summary', () => {
    const lines: string[] = [];
    const log = smtpConsoleLogger(new Redactor([]), (l: string) => lines.push(l));
    log.debug({ tnx: 'message' }, 'Subject: Test mail\r\n\r\nbody text');
    log.info({ tnx: 'message' }, '<%s bytes encoded mime message (source size %s bytes)>', 512, 500);
    expect(lines).toEqual(['[mail] smtp <512 bytes encoded mime message (source size 500 bytes)>']);
  });

  /**
   * A real send through nodemailer to a throwaway SMTP server on 127.0.0.1 (net only): the
   * verbose transport logs the conversation but never the password (AUTH PLAIN, AUTH LOGIN)
   * nor the message text.
   */
  async function sendThroughFakeRelay(authMethod: 'PLAIN' | 'LOGIN'): Promise<{ lines: string[]; ok: boolean; received: string }> {
    let received = '';
    const server = net.createServer(sock => {
      let buf = '';
      let inData = false;
      let loginStep = 0;
      sock.write('220 fake.local ESMTP\r\n');
      sock.on('data', d => {
        buf += d.toString('utf8');
        let i: number;
        while ((i = buf.indexOf('\r\n')) >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 2);
          received += line + '\n';
          if (inData) {
            if (line === '.') { inData = false; sock.write('250 2.0.0 queued as ABC123\r\n'); }
            continue;
          }
          if (loginStep === 1) { loginStep = 2; sock.write('334 UGFzc3dvcmQ6\r\n'); continue; }
          if (loginStep === 2) { loginStep = 0; sock.write('235 2.7.0 ok\r\n'); continue; }
          if (/^EHLO/i.test(line)) sock.write(`250-fake.local\r\n250 AUTH ${authMethod}\r\n`);
          else if (/^AUTH PLAIN/i.test(line)) sock.write('235 2.7.0 ok\r\n');
          else if (/^AUTH LOGIN/i.test(line)) { loginStep = 1; sock.write('334 VXNlcm5hbWU6\r\n'); }
          else if (/^(MAIL|RCPT)/i.test(line)) sock.write('250 ok\r\n');
          else if (/^DATA/i.test(line)) { inData = true; sock.write('354 go\r\n'); }
          else if (/^QUIT/i.test(line)) { sock.write('221 bye\r\n'); sock.end(); }
          else sock.write('502 no\r\n');
        }
      });
    });
    await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as net.AddressInfo).port;
    const lines: string[] = [];
    const spy = jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); });
    try {
      const cfg = readMailConfig({
        SMTP_SERVER: '127.0.0.1', SMTP_PORT: String(port), SMTP_AUTHENTICATION: 'plain', SMTP_USER_NAME: 'relayuser',
        SMTP_PASSWORD: 'Very-Secret-Relay-Pw-42', SMTP_ENABLE_STARTTLS_AUTO: 'false', EMAIL_FROM_ADDRESS: 'bd@example.org',
      } as NodeJS.ProcessEnv, () => null, new Set());
      const r = await new Mailer(cfg).send({ to: 'alice@example.org', subject: 'Test mail', text: 'BODY-MARKER-TEXT', html: '<p>BODY-MARKER-HTML</p>' }, { verbose: true });
      return { lines, ok: r.ok, received };
    } finally {
      spy.mockRestore();
      await new Promise<void>(r => server.close(() => r()));
    }
  }

  it.each(['PLAIN', 'LOGIN'] as const)('AUTH %s against a local relay: conversation logged, no password, no message content', async method => {
    const { lines, ok, received } = await sendThroughFakeRelay(method);
    expect(ok).toBe(true);
    expect(received).toContain('BODY-MARKER-TEXT');
    const pwB64 = Buffer.from('Very-Secret-Relay-Pw-42').toString('base64');
    expect(received).toMatch(method === 'LOGIN' ? new RegExp(pwB64) : /AUTH PLAIN \S+/);
    const out = lines.join('\n');
    expect(out).toMatch(/\[mail\] smtp C: EHLO/);
    expect(out).toMatch(/\[mail\] smtp S: 250 2\.0\.0 queued as ABC123/);
    expect(out).toContain(`C: AUTH ${method}`);
    expect(out).toMatch(/RCPT TO:<alice@example\.org>/);
    expect(out).not.toContain('Very-Secret-Relay-Pw-42');
    expect(out).not.toContain(pwB64);
    expect(out).not.toContain(Buffer.from('\u0000relayuser\u0000Very-Secret-Relay-Pw-42').toString('base64'));
    expect(out).not.toMatch(/BODY-MARKER|Subject: /);
  });
});
