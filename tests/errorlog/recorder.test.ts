/** Recorder: redaction, never throwing, bounded queue, no recursion, console hook, process handlers. */
import { EventEmitter } from 'events';
import { ErrorRecorder, recordConsole, recordProcessError, consoleTag, redactCredentials } from '../../src/errorlog/recorder';
import { RateLimiter } from '../../src/diagnostics/security';
import { ErrorLogStore } from '../../src/errorlog/store';
import { Redactor } from '../../src/diagnostics/redact';
import { addConsoleSink, installConsoleRing, LogRing } from '../../src/diagnose/log-ring';
import { installProcessHandlers } from '../../src/server/process-handlers';
import { makeLog } from './helpers';

const PASSWORD = 'S3cr3t-P4ssw0rd!';
const SEED = 'JBSWY3DPEHPK3PXP';
const COOKIE = 'phpsess-0123456789abcdef';

describe('redaction', () => {
  it('nothing secret is stored: message, stack, context keys and values', async () => {
    const { store, recorder } = await makeLog();
    recorder.setRedactor(() => new Redactor([PASSWORD, SEED, COOKIE]));
    recorder.record({
      source: 'login', severity: 'error',
      message: `login with ${PASSWORD} failed; Cookie PHPSESSID=${COOKIE}; url /x?csrfToken=abcd1234efgh&a=1`,
      stack: `Error: seed ${SEED}\n    at x`,
      context: { password: 'hunter22', token: 'tok-123456', nested: { cookie: 'c=1', mfaSeed: SEED, note: `uses ${PASSWORD}` }, code: '123456', apiKey: 'k', authorization: 'Basic abc' },
    });
    await recorder.flush();
    const [g] = (await store.list()).rows;
    const full = JSON.stringify(await store.get(g.id));
    for (const secret of [PASSWORD, SEED, COOKIE, 'hunter22', 'tok-123456', 'abcd1234efgh', '"123456"']) expect(full).not.toContain(secret);
    expect(full).toContain('<redacted:len=');
    await store.close();
  });

  it('environment secrets are redacted by the default redactor', async () => {
    const prev = { pw: process.env.BITDEFENDER_PASSWORD, seed: process.env.BITDEFENDER_MFA_SEED };
    process.env.BITDEFENDER_PASSWORD = Buffer.from(PASSWORD).toString('base64');
    process.env.BITDEFENDER_MFA_SEED = SEED;
    try {
      const store = new ErrorLogStore(':memory:', { maxGroups: 10, maxSamples: 2, retentionDays: 1 });
      const r = new ErrorRecorder({ flushMs: 1, log: () => undefined });
      r.attach(store);
      r.record({ source: 'console', severity: 'error', message: `boom ${PASSWORD} ${SEED} ${process.env.BITDEFENDER_PASSWORD}` });
      await r.flush();
      const json = JSON.stringify((await store.list()).rows);
      expect(json).not.toContain(PASSWORD);
      expect(json).not.toContain(SEED);
      expect(json).not.toContain(process.env.BITDEFENDER_PASSWORD);
      await store.close();
    } finally {
      process.env.BITDEFENDER_PASSWORD = prev.pw;
      process.env.BITDEFENDER_MFA_SEED = prev.seed;
      if (prev.pw === undefined) delete process.env.BITDEFENDER_PASSWORD;
      if (prev.seed === undefined) delete process.env.BITDEFENDER_MFA_SEED;
    }
  });

  it('the setup page path is never stored, large context is summarised, control characters dropped', async () => {
    const { store, recorder } = await makeLog();
    recorder.record({ source: 'console', severity: 'warn', message: 'retry on /setup/ please\u0007', context: { link: '/setup/api/reset-login', big: 'x'.repeat(10_000) } });
    recorder.record({ source: 'console', severity: 'warn', message: 'see /setup/api/state', context: { link: '/setup/api/state' } });
    await recorder.flush();
    const all = JSON.stringify(await Promise.all((await store.list()).rows.map(g => store.get(g.id))));
    expect(all).not.toMatch(/\/setup\//);
    expect(all).toContain('<admin page>');
    expect(all).toContain('"truncated":true');
    expect(all).not.toContain('\\u0007');
    await store.close();
  });
});

describe('credentials the value redactor does not know', () => {
  it('Authorization / Cookie headers, key=value secrets, URL user:password and the SMTP password', async () => {
    const prev = process.env.SMTP_PASSWORD;
    process.env.SMTP_PASSWORD = 'smtp-pass-9876';
    try {
      const { store, recorder } = await makeLog();
      recorder.record({
        source: 'console', severity: 'error',
        message: 'upstream said Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def; Cookie: sid=s3ss10n; apiKey=AKIA123456 relay smtp-pass-9876 https://bob:hunter2@proxy.example:8080/x',
        context: { headers: { Authorization: 'Basic Ym9iOmh1bnRlcjI=', 'x-api-key': 'k-123456', 'Proxy-Authorization': 'Negotiate abc' }, smtpPassword: 'p' },
      });
      await recorder.flush();
      const json = JSON.stringify(await store.get((await store.list()).rows[0].id));
      for (const secret of ['eyJhbGciOiJIUzI1NiJ9', 's3ss10n', 'AKIA123456', 'smtp-pass-9876', 'hunter2', 'Ym9iOmh1bnRlcjI', 'k-123456', 'Negotiate abc']) expect(json).not.toContain(secret);
      expect(json).toContain('Bearer <redacted>');
      await store.close();
    } finally {
      if (prev === undefined) delete process.env.SMTP_PASSWORD;
      else process.env.SMTP_PASSWORD = prev;
    }
  });

  it('leaves ordinary text alone', () => {
    expect(redactCredentials('connect ECONNREFUSED 10.0.0.1:443 (token expired)')).toBe('connect ECONNREFUSED 10.0.0.1:443 (token expired)');
  });

  it('the rate limiter keeps at most 10000 keys', () => {
    const l = new RateLimiter(5, 60_000);
    for (let i = 0; i < 12_000; i++) l.check(`u:${i}`);
    expect((l as unknown as { hits: Map<string, number[]> }).hits.size).toBeLessThanOrEqual(10_001);
  });
});

describe('robustness', () => {
  it('record never throws, even with hostile input or a broken redactor', () => {
    const r = new ErrorRecorder({ log: () => undefined });
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    r.setRedactor(() => { throw new Error('broken'); });
    expect(() => r.record({ source: 'x', severity: 'error', message: null as unknown as string, context: circular })).not.toThrow();
    expect(() => r.record({ source: 'x', severity: 'bogus' as never, message: 'm', at: NaN })).not.toThrow();
    expect(() => r.record(undefined as never)).not.toThrow();
  });

  it('the pending queue is bounded: new distinct errors beyond it are counted as dropped', () => {
    const r = new ErrorRecorder({ maxPendingGroups: 10, log: () => undefined });
    for (let i = 0; i < 50; i++) r.record({ source: 'console', severity: 'warn', message: `failure ${String.fromCharCode(65 + (i % 26))}${String.fromCharCode(65 + Math.floor(i / 26))}` });
    expect(r.stats()).toMatchObject({ recorded: 50, dropped: 40, pending: 10 });
    // known groups still count
    r.record({ source: 'console', severity: 'warn', message: 'failure AA' });
    expect(r.stats().pending).toBe(11);
  });

  it('record() does not touch the database (batched); a failing write logs once, never feeds itself, and recovers', async () => {
    const store = new ErrorLogStore(':memory:', { maxGroups: 10, maxSamples: 2, retentionDays: 1 });
    await store.ready;
    const logs: string[] = [];
    const r = new ErrorRecorder({ flushMs: 60_000, log: l => { logs.push(l); console.error(l); } });
    const ring = new LogRing(10, []);
    const fake = { warn: jest.fn(), error: jest.fn(), log: jest.fn() } as unknown as Console;
    installConsoleRing(ring, fake);
    addConsoleSink((level, args) => recordConsole(level, args, r), fake);
    const spy = jest.spyOn(console, 'error').mockImplementation((...a: unknown[]) => (fake.error as (...x: unknown[]) => void)(...a));
    const write = jest.spyOn(store, 'writeBatch');
    try {
      r.attach(store);
      r.record({ source: 'console', severity: 'error', message: 'first' });
      expect(write).not.toHaveBeenCalled();
      write.mockRejectedValue(new Error('SQLITE_FULL: disk full'));
      await r.flush();
      r.record({ source: 'console', severity: 'error', message: 'second' });
      await r.flush();
      expect(logs).toEqual([expect.stringContaining('SQLITE_FULL')]);
      expect(r.stats()).toMatchObject({ writeFailures: 2, dropped: 2, pending: 0 });
      write.mockRestore();
      r.record({ source: 'console', severity: 'error', message: 'third' });
      await r.flush();
      expect(logs[1]).toContain('works again');
      // The failure lines went to the console but were not recorded as errors themselves
      const titles = (await store.list()).rows.map(g => g.title);
      expect(titles).toEqual(['third']);
      expect(ring.lines().some(l => l.msg.includes('SQLITE_FULL'))).toBe(true);
    } finally {
      spy.mockRestore();
      await r.detach(store);
      await store.close();
    }
  });
});

describe('console hook', () => {
  it('feeds warn/error lines (stack of an Error argument, tag as kind); quiet() and separators are skipped; output unchanged', async () => {
    const { store, recorder } = await makeLog();
    const out: unknown[][] = [];
    const fake = { warn: (...a: unknown[]) => out.push(['warn', ...a]), error: (...a: unknown[]) => out.push(['error', ...a]) } as unknown as Console;
    installConsoleRing(new LogRing(10, []), fake);
    addConsoleSink((level, args) => recordConsole(level, args, recorder), fake);
    const err = new Error('worker blew up');
    fake.error('❌ [QUEUE] Worker cycle error:', err);
    fake.warn('[mail] request 1 attempt 1/3 failed: ETIMEDOUT');
    fake.error('=======================================');
    recorder.quiet(() => fake.error('[http] 500 GET /x: printed only'));
    expect(out).toHaveLength(4);
    await recorder.flush();
    const rows = (await store.list({ limit: 10 })).rows;
    expect(rows.map(r => [r.source, r.severity, r.kind]).sort()).toEqual([['console', 'error', 'QUEUE'], ['console', 'warn', 'mail']]);
    const q = rows.find(r => r.kind === 'QUEUE')!;
    expect((await store.get(q.id))!.samples[0].stack).toContain('worker blew up');
    expect(consoleTag('⚠️ [AUTH] x')).toBe('AUTH');
    expect(consoleTag('no tag')).toBeNull();
    await store.close();
  });
});

describe('process errors', () => {
  it('uncaughtException is recorded with its stack, flushed, then the process exits 1; unhandledRejection keeps running', async () => {
    const { store, recorder } = await makeLog();
    const proc = new EventEmitter();
    // Awaits the exit itself (the flush writes to SQLite): a fixed 50 ms sleep raced it on a busy machine
    let exited!: () => void;
    const exitCalled = new Promise<void>(r => { exited = r; });
    const exit = jest.fn(() => exited());
    const spy = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      installProcessHandlers(proc as never, { recorder, exit, flushTimeoutMs: 5000 });
      proc.emit('unhandledRejection', new TypeError('stray rejection'), Promise.resolve());
      proc.emit('uncaughtException', new RangeError('fatal thing'));
      await exitCalled;
      expect(exit).toHaveBeenCalledWith(1);
      expect(exit).toHaveBeenCalledTimes(1);
      expect(spy.mock.calls.flat().join('\n')).toContain('UNCAUGHT EXCEPTION');
      const rows = (await store.list()).rows;
      expect(rows.map(r => [r.source, r.kind, r.title]).sort()).toEqual([
        ['process', 'uncaughtException', 'RangeError: fatal thing'],
        ['process', 'unhandledRejection', 'TypeError: stray rejection'],
      ]);
      const g = await store.get(rows.find(r => r.kind === 'uncaughtException')!.id);
      expect(g!.samples[0].stack).toContain('fatal thing');
      expect(g!.samples[0].context).toMatchObject({ type: 'RangeError' });
    } finally {
      spy.mockRestore();
      await store.close();
    }
  });

  it('exits after the timeout when the flush hangs; non-Error reasons are inspected', async () => {
    const r = new ErrorRecorder({ log: () => undefined });
    jest.spyOn(r, 'flush').mockReturnValue(new Promise(() => undefined));
    const proc = new EventEmitter();
    const exit = jest.fn();
    const spy = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      installProcessHandlers(proc as never, { recorder: r, exit, flushTimeoutMs: 20 });
      proc.emit('uncaughtException', new Error('x'));
      await new Promise(res => setTimeout(res, 60));
      expect(exit).toHaveBeenCalledWith(1);
      recordProcessError('unhandledRejection', { reason: 'plain object' }, r);
      expect(r.stats().pending).toBe(2);
    } finally {
      spy.mockRestore();
    }
  });
});
