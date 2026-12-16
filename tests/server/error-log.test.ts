/** Every response with status >= 400 gets one console line; identical lines are summed up. */
import express from 'express';
import request from 'supertest';
import { errorResponseLogger, errorTextOf, setErrorLogBody } from '../../src/server/error-log';
import { Redactor } from '../../src/diagnostics/redact';
import { redactForLog } from '../../src/server/log-safe';

function setup(now: () => number = Date.now) {
  const warns: string[] = [];
  const errors: string[] = [];
  const app = express();
  app.use(errorResponseLogger({ now, warn: l => warns.push(l), error: l => errors.push(l) }));
  app.get('/ok', (_req, res) => { res.json({ fine: true }); });
  app.post('/mail/test', (_req, res) => { res.status(409).json({ error: 'SMTP_SERVER is not set: no relay to send through', code: 'mail_not_configured' }); });
  app.get('/boom', (_req, res) => { res.status(502).json({ error: 'Upstream failed', message: 'connect ECONNREFUSED', hint: 'check the port' }); });
  app.get('/plain', (_req, res) => { res.status(404).end(); });
  return { app, warns, errors };
}

describe('errorResponseLogger', () => {
  it('logs 4xx as a warning with user, path, text and code; nothing for 2xx', async () => {
    const { app, warns, errors } = setup();
    await request(app).get('/ok');
    await request(app).post('/mail/test?x=secret').set('X-Authentik-Username', 'alice');
    expect(errors).toEqual([]);
    expect(warns).toEqual(['[http] 409 POST /mail/test by alice: SMTP_SERVER is not set: no relay to send through (mail_not_configured)']);
  });

  it('logs 5xx as an error with message and hint, and a body-less response with its status text', async () => {
    const { app, warns, errors } = setup();
    await request(app).get('/boom');
    await request(app).get('/plain');
    expect(errors).toEqual(['[http] 502 GET /boom: Upstream failed: connect ECONNREFUSED | hint: check the port']);
    expect(warns).toEqual(['[http] 404 GET /plain: Not Found']);
  });

  it('prints an identical line once per minute and then says how many it held back', async () => {
    let now = 1_000_000;
    const { app, errors } = setup(() => now);
    await request(app).get('/boom');
    await request(app).get('/boom');
    await request(app).get('/boom');
    expect(errors).toHaveLength(1);
    now += 60_000;
    await request(app).get('/boom');
    expect(errors).toHaveLength(2);
    expect(errors[1]).toContain('(+2 identical since the last line)');
  });

  it('errorTextOf reads error, message, details, code and hint', () => {
    expect(errorTextOf({ error: 'A', message: 'A', details: 'B' })).toBe('A: B');
    expect(errorTextOf('  text ')).toBe('text');
    expect(errorTextOf(null)).toBe('');
  });
});

describe('errorResponseLogger: bodies that are not res.json, cut-off responses, secrets', () => {
  function app2(): { app: express.Express; warns: string[]; errors: string[] } {
    const warns: string[] = [];
    const errors: string[] = [];
    const app = express();
    app.use(errorResponseLogger({
      warn: l => warns.push(l), error: l => errors.push(l),
      redactor: () => new Redactor(['s3cr3t-session-cookie']),
    }));
    app.get('/text', (_req, res) => { res.status(500).send('Disk full on /data'); });
    app.get('/html', (_req, res) => { res.status(502).type('html').send('<html><body><h1>Bad gateway</h1></body></html>'); });
    app.get('/jsonstring', (_req, res) => { res.status(400).type('json').send(JSON.stringify({ error: 'bad id', code: 'invalid_id' })); });
    app.get('/buffer', (_req, res) => { res.status(500).send(Buffer.from('binary \u0000 stuff')); });
    app.get('/sendobj', (_req, res) => { res.status(422).send({ error: 'via send' }); });
    app.get('/locals', (_req, res) => {
      setErrorLogBody(res, { error: 'Forbidden', message: 'Requires group: admins', userGroups: ['g-secret'], fields: { mfaSeed: 'not base32: contains "0", "1"' } });
      res.status(403).end('{}');
    });
    app.get('/secret', (_req, res) => { res.status(502).json({ error: 'console said PHPSESSID=s3cr3t-session-cookie expired' }); });
    app.get('/cut', (_req, res) => {
      res.status(200).setHeader('Content-Type', 'application/octet-stream');
      res.write(Buffer.alloc(1024));
      setTimeout(() => res.destroy(new Error('upstream died')), 10);
    });
    app.get('/sse', (_req, res) => {
      res.setHeader('Content-Type', 'text/event-stream');
      res.write('event: x\ndata: 1\n\n');
      setTimeout(() => res.destroy(), 10);
    });
    app.get('/slow', (_req, res) => { setTimeout(() => { if (!res.destroyed) res.status(500).json({ error: 'late' }); }, 200); });
    return { app, warns, errors };
  }
  const settle = (ms = 50): Promise<void> => new Promise(r => setTimeout(r, ms));

  it('res.send text / HTML / JSON string / object bodies give their text; a Buffer body gives the status text', async () => {
    const { app, warns, errors } = app2();
    await request(app).get('/text');
    await request(app).get('/html');
    await request(app).get('/jsonstring');
    await request(app).get('/buffer');
    await request(app).get('/sendobj');
    expect(errors).toEqual([
      '[http] 500 GET /text: Disk full on /data',
      '[http] 502 GET /html: Bad gateway',
      '[http] 500 GET /buffer: Internal Server Error',
    ]);
    expect(warns).toEqual(['[http] 400 GET /jsonstring: bad id (invalid_id)', '[http] 422 GET /sendobj: via send']);
  });

  it('a body handed over with setErrorLogBody: error/message and field NAMES only (no group list, no field messages)', async () => {
    const { app, warns } = app2();
    await request(app).get('/locals');
    expect(warns).toEqual(['[http] 403 GET /locals: Forbidden: Requires group: admins [fields: mfaSeed]']);
  });

  it('redacts the user header too (a direct-port client can put anything in it)', async () => {
    const { app, errors } = app2();
    await request(app).get('/text').set('X-Authentik-Username', 'x s3cr3t-session-cookie');
    expect(errors).toHaveLength(1);
    expect(errors[0]).not.toContain('s3cr3t-session-cookie');
  });

  it('redactForLog removes the environment secrets, including the Public API key', () => {
    const saved = process.env.BITDEFENDER_API_KEY;
    process.env.BITDEFENDER_API_KEY = 'pubapikey-123456789';
    try {
      expect(redactForLog(new Error('401 for key pubapikey-123456789'))).not.toContain('pubapikey-123456789');
    } finally {
      if (saved === undefined) delete process.env.BITDEFENDER_API_KEY; else process.env.BITDEFENDER_API_KEY = saved;
    }
  });

  it('redacts with the redactor it is given', async () => {
    const { app, errors } = app2();
    await request(app).get('/secret');
    expect(errors).toHaveLength(1);
    expect(errors[0]).not.toContain('s3cr3t-session-cookie');
    expect(errors[0]).toContain('PHPSESSID=<redacted');
  });

  it('a download cut off after its headers gets a warning; an event stream that ends and a client that left before any answer do not', async () => {
    const { app, warns, errors } = app2();
    await request(app).get('/cut').catch(() => undefined);
    await request(app).get('/sse').catch(() => undefined);
    await request(app).get('/slow').timeout(30).catch(() => undefined);
    await settle(300);
    expect(errors).toEqual([]);
    expect(warns).toEqual(['[http] 200 GET /cut: response cut off before its end (client closed the connection or the server stream failed)']);
  });

  it('distinct texts on the same path are not merged; a success body is never kept', async () => {
    let n = 0;
    const warns: string[] = [];
    const app = express();
    app.use(errorResponseLogger({ warn: l => warns.push(l), error: l => warns.push(l) }));
    app.get('/v', (_req, res) => { n++; res.status(409).json({ error: `state ${n % 2}` }); });
    for (let i = 0; i < 4; i++) await request(app).get('/v');
    expect(warns).toEqual(['[http] 409 GET /v: state 1', '[http] 409 GET /v: state 0']);
  });

  it('errorTextOf: nested error objects, missing names, JSON strings', () => {
    expect(errorTextOf({ error: { message: 'inner' } })).toBe('inner');
    expect(errorTextOf({ error: 'x', missing: ['A', 'B'] })).toBe('x [missing: A, B]');
    expect(errorTextOf('{"error":"j","hint":"h"}')).toBe('j | hint: h');
  });
});
