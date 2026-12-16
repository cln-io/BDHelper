/**
 * One sanitising pipeline for every stored string (message, labels, context keys and values, every stack
 * line, the serialised context): regression tests for each bypass, asserted on the raw SQLite rows and on
 * the export.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import express from 'express';
import request from 'supertest';
import sqlite3 from 'sqlite3';
import { ErrorRecorder, errorLog, isSecretKey } from '../../src/errorlog/recorder';
import { ErrorLogStore } from '../../src/errorlog/store';
import { Redactor } from '../../src/diagnostics/redact';
import { registerDashboard } from '../../src/dashboard/index';
import type { FileQueuePort } from '../../src/dashboard/queue-port';

const PASSWORD = 'Hunter2-Corp-Pass';
const port: FileQueuePort = { submit: async () => ({ jobId: 'x' }), get: async () => null, cancel: async () => false, content: async () => null };

function rawRows(file: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const db = new sqlite3.Database(file, sqlite3.OPEN_READONLY);
    db.all('SELECT * FROM error_groups', (e1, g) => {
      if (e1) return reject(e1);
      db.all('SELECT * FROM error_samples', (e2, s) => {
        if (e2) return reject(e2);
        db.close(() => resolve(JSON.stringify([g, s])));
      });
    });
  });
}

/** Record through `fill` (and/or the HTTP app), then return the raw DB text + the JSON and CSV export. */
async function capture(fill: (r: ErrorRecorder, app: express.Express) => Promise<void> | void, hash = false): Promise<string> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'errredact-'));
  const file = path.join(dir, 'errors.db');
  const store = new ErrorLogStore(file, { maxGroups: 100, maxSamples: 5, retentionDays: 90 });
  await store.ready;
  await errorLog.detach();
  errorLog.attach(store);
  errorLog.setRedactor(() => new Redactor([PASSWORD]));
  if (hash) process.env.JOB_LOG_PATHS = 'hash';
  const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
  const app = express();
  const h = registerDashboard(app, { port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false, errorLog: { store: () => store } });
  try {
    await fill(errorLog, app);
    await errorLog.flush();
    const exp = (await request(app).get('/dashboard/api/errors/export')).text + (await request(app).get('/dashboard/api/errors/export?format=csv')).text;
    await h.stop();
    await errorLog.detach(store);
    await store.close();
    return (await rawRows(file)) + exp;
  } finally {
    delete process.env.JOB_LOG_PATHS;
    errorLog.setRedactor(() => new Redactor([]));
    log.mockRestore();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const absent = (text: string, ...needles: string[]) => {
  for (const n of needles) expect([n, text.includes(n)]).toEqual([n, false]);
};

describe('context', () => {
  it('a secret used as a context KEY is redacted', async () => {
    const out = await capture(r => r.record({ source: 'console', severity: 'error', message: 'boom', context: { [PASSWORD]: 'value', [`x-${PASSWORD}`]: 1 } }));
    absent(out, PASSWORD);
    expect(out).toContain('<redacted:len=');
  });

  it('values under secret-looking keys are redacted whatever their type (number, array, object)', async () => {
    const out = await capture(r => r.record({
      source: 'console', severity: 'error', message: 'boom',
      context: { pwd: 918273, otp: [111222, 333444], userPassword: true, nested: { apiKey: { value: 'k-live-abcdef' }, sessionId: 99887766 }, MFA_SEED: 'JBSWY3DP' },
    }));
    absent(out, '918273', '111222', '333444', 'k-live-abcdef', '99887766', 'JBSWY3DP');
    expect(out).toContain('<redacted>');
  });

  it('anything nested deeper than the limit is replaced, not passed through', async () => {
    let deep: Record<string, unknown> = { note: `deep ${PASSWORD} deep-unlisted-secret-text` };
    for (let i = 0; i < 12; i++) deep = { level: deep };
    const out = await capture(r => r.record({ source: 'console', severity: 'error', message: 'boom', context: deep }));
    absent(out, PASSWORD, 'deep-unlisted-secret-text');
    expect(out).toContain('<nested too deep>');
  });

  it('isSecretKey', () => {
    for (const k of ['password', 'pwd', 'PASS', 'db_pass', 'clientSecret', 'x-api-key', 'apiKey', 'Authorization', 'set-cookie', 'mfaSeed', 'otp', 'csrfToken', 'PHPSESSID']) expect([k, isSecretKey(k)]).toEqual([k, true]);
    for (const k of ['passed', 'bypass', 'jobId', 'host', 'path', 'durationMs', 'api', 'keys', 'status', 'route']) expect([k, isSecretKey(k)]).toEqual([k, false]);
  });
});

describe('labels', () => {
  it('an Authorization / Cookie header value in kind or route is redacted', async () => {
    const out = await capture(r => {
      r.record({ source: 'http', severity: 'error', kind: 'Authorization: Bearer eyJ0eXAi.label-token.sig', route: 'Cookie: sid=label-cookie-value', status: 500, message: 'boom' });
      r.record({ source: 'console', severity: 'error', kind: `apiKey=label-api-key-1 ${PASSWORD}`, message: 'boom2' });
    });
    absent(out, 'label-token', 'label-cookie-value', 'label-api-key-1', PASSWORD);
  });
});

describe('stacks (JOB_LOG_PATHS=hash)', () => {
  it('Windows and UNC paths in stack FRAMES are fingerprinted; the service\'s own POSIX frames stay', async () => {
    const stack = [
      'Error: boom',
      '    at readIt (C:\\Users\\John Doe\\AppData\\Local\\stack-win-dir\\x.js:1:2)',
      '    at copy (\\\\fileserver9\\share\\Team Folder\\stack-unc-dir\\y.js:3:4)',
      '    at handler (/home/alice/stack-posix-dir/z.js:5:6)',
      '    at Layer.handle (/app/dist/server/app.js:7:8)',
    ].join('\n');
    const out = await capture(r => r.record({ source: 'process', severity: 'error', message: 'boom', stack }), true);
    absent(out, 'John Doe', 'stack-win-dir', 'fileserver9', 'Team Folder', 'stack-unc-dir', 'stack-posix-dir');
    expect(out).toContain('/app/dist/server/app.js:7:8');
  });

  it('a browser-reported stack gets the full sanitiser on every line (credential and paths, own-code frames too)', async () => {
    const out = await capture(async (_r, app) => {
      const res = await request(app).post('/dashboard/api/client-errors').set('X-Authentik-Username', 'bob').send({
        kind: 'error', message: 'TypeError: x',
        stack: [
          'TypeError: x',
          '    at f (https://bdhelper.example/dashboard/app.js?token=browser-token-1:1:2)',
          '    at g (/home/alice/browser dir/browser-posix.js:1:1) Authorization: Bearer browser-bearer-2',
          '    at h (C:\\Users\\Mallory\\browser-win.js:2:2)',
          `    at i (/app/dist/claimed-own-code.js:3:3) ${PASSWORD}`,
        ].join('\n'),
      });
      expect(res.status).toBe(204);
    }, true);
    absent(out, 'browser-token-1', 'browser-posix', 'browser-bearer-2', 'Mallory', 'browser-win', 'claimed-own-code', PASSWORD);
  });
});

describe('unknown paths with spaces (JOB_LOG_PATHS=hash)', () => {
  const cases: Array<[string, string, string[]]> = [
    ['Windows, unquoted, mid-sentence', 'Path does not exist on endpoint: C:\\Users\\John Doe\\My Documents\\report final.docx (pathExists: false)', ['John', 'Doe', 'My Documents', 'report final']],
    ['Windows, unquoted, end of line', 'cannot read C:\\Users\\Jane Roe\\Desktop\\budget plan 2027.xlsx', ['Jane', 'Roe', 'Desktop', 'budget plan']],
    ['Windows, quoted', 'open "C:\\Program Files\\Vendor Suite\\conf main.ini" failed', ['Program Files', 'Vendor Suite', 'conf main']],
    ['UNC, unquoted, mid-sentence', 'copy from \\\\server\\share\\Team Folder\\x y.txt; retry later', ['server', 'share', 'Team Folder', 'x y.txt']],
    ['UNC, quoted', "open '\\\\nas01\\Board Minutes\\q3 notes.txt' failed", ['nas01', 'Board Minutes', 'q3 notes']],
    ['Unix after a colon', 'Path does not exist: /home/user/My Files/private notes.txt', ['/home/user', 'My Files', 'private notes']],
    ['Unix, quoted', "stat '/srv/data/Shared Docs/plan b.pdf' failed", ['/srv/data', 'Shared Docs', 'plan b']],
  ];
  it.each(cases)('%s: nothing after the prefix survives in message, context, stack or export', async (_name, text, leaks) => {
    const out = await capture(r => r.record({
      source: 'job', severity: 'error', kind: 'path_missing', message: text,
      context: { error: text, notes: [text] }, stack: `Error: ${text}\n    at run (/app/dist/queue/job-queue.js:1:1)`,
    }), true);
    absent(out, ...leaks);
    expect(out).toContain('<path ');
  });

  it('with JOB_LOG_PATHS=full the text is kept', async () => {
    const out = await capture(r => r.record({ source: 'job', severity: 'error', message: 'cannot read C:\\Users\\Jane Roe\\x.txt' }));
    expect(out).toContain('Jane Roe');
  });
});
