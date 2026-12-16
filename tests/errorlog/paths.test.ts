/**
 * JOB_LOG_PATHS=hash keeps remote file paths out of the error log: message, samples, context and the
 * export, checked on the raw database rows; `full` (default) keeps them as the console prints them.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import express from 'express';
import request from 'supertest';
import sqlite3 from 'sqlite3';
import { errorLog } from '../../src/errorlog/recorder';
import { ErrorLogStore } from '../../src/errorlog/store';
import { JobDatabase } from '../../src/queue/job-queue';
import { FileRetrievalQueue } from '../../src/queue/file-retrieval-queue';
import FileUploadQueue from '../../src/queue/file-upload-queue';
import { scrubPaths } from '../../src/queue/job-log';
import { logSafeText } from '../../src/server/log-safe';
import { registerDashboard } from '../../src/dashboard/index';
import type { FileQueuePort } from '../../src/dashboard/queue-port';

const PATHS = {
  windows: 'C:\\Users\\bob\\Documents\\Q3 board minutes.docx',
  unc: '\\\\fileserver01\\finance\\payroll\\salaries-2026.xlsx',
  unix: '/home/alice/.ssh/id_ed25519.pub',
};

const device = { protectedEntityId: 'pe1', endpointId: 'ep1', name: 'HOST1', fqdn: null, ip: null, os: null,
  isOnline: true, lastSync: null, powerState: null, remoteAccessCapable: true, matchedBy: 'exact' as const };
const client = () => ({ resolve: jest.fn(async () => device), isOnline: jest.fn(async () => true) } as any);
const failing = (error: string) => ({ executeOperations: jest.fn(async () => [{ success: false, fileName: 'a', fileSize: 0, fileContent: Buffer.alloc(0), error }]) } as any);

/** Every text column of both tables, straight from the SQLite file. */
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

const port: FileQueuePort = { submit: async () => ({ jobId: 'x' }), get: async () => null, cancel: async () => false, content: async () => null };

async function run(mode: 'hash' | 'full', jobPath: string, error: (p: string) => string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'errpaths-'));
  const file = path.join(dir, 'errors.db');
  const store = new ErrorLogStore(file, { maxGroups: 100, maxSamples: 5, retentionDays: 90 });
  await store.ready;
  await errorLog.detach();
  errorLog.attach(store);
  await store.purge({});
  const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
  const db = new JobDatabase(':memory:');
  await db.ready;
  process.env.JOB_LOG_PATHS = mode;
  try {
    const q = new FileRetrievalQueue(client(), failing(error(jobPath)), { db, storage: null });
    await q.submitJob({ deviceId: 'pe1', filePath: jobPath, requestedBy: 'alice' });
    await q.runCycle();
    await errorLog.flush();
    const app = express();
    const h = registerDashboard(app, { port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false, errorLog: { store: () => store } });
    const exp = (await request(app).get('/dashboard/api/errors/export')).text + (await request(app).get('/dashboard/api/errors/export?format=csv')).text;
    await h.stop();
    await errorLog.detach(store);
    await store.close();
    return { raw: await rawRows(file), exp };
  } finally {
    delete process.env.JOB_LOG_PATHS;
    log.mockRestore();
    await db.release();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** The forms a path can take inside stored text (JSON in the DB doubles backslashes). */
const forms = (p: string): string[] => {
  const base = p.split(/[\\/]/).pop()!;
  return [p, JSON.stringify(p).slice(1, -1), p.replace(/\\/g, '/'), encodeURIComponent(p), base, 'bob\\\\Documents', 'finance', '.ssh'];
};

describe('JOB_LOG_PATHS=hash', () => {
  it.each(Object.entries(PATHS))('a failed retrieval stores no clear-text %s path (DB rows and export)', async (_k, p) => {
    const { raw, exp } = await run('hash', p, x => `Path does not exist on endpoint: ${x} (pathExists: false); also "${x.replace(/\\/g, '/')}" and ${encodeURIComponent(x)}`);
    expect(raw).toContain('<path ');
    for (const f of forms(p).filter(f => p.includes(f.replace(/\\\\/g, '\\')) || f === encodeURIComponent(p))) {
      if (f === 'finance' && !p.includes('finance')) continue;
      expect([f, raw.includes(f)]).toEqual([f, false]);
      expect([f, exp.includes(f)]).toEqual([f, false]);
    }
  });

  it('an unrelated path in the error text (not the job path) is fingerprinted by the generic pass', async () => {
    const { raw } = await run('hash', PATHS.windows, () => 'Copy to D:\\staging\\tmp\\x.bin failed; see /var/tmp/edr/stage.log');
    expect(raw).not.toContain('staging');
    expect(raw).not.toContain('stage.log');
  });

  it('the upload queue: destination path and file name', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'errpaths-'));
    const store = new ErrorLogStore(path.join(dir, 'e.db'), { maxGroups: 100, maxSamples: 5, retentionDays: 90 });
    await store.ready;
    await errorLog.detach();
    errorLog.attach(store);
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const db = new JobDatabase(':memory:');
    await db.ready;
    process.env.JOB_LOG_PATHS = 'hash';
    try {
      const orch = { executeOperations: jest.fn(async () => [{ success: false, error: 'Upload of payroll-final.xlsx to C:\\Drop\\payroll-final.xlsx refused' }]) } as any;
      const q = new FileUploadQueue(client(), orch, { db });
      await q.submitJob({ deviceId: 'pe1', fileName: 'payroll-final.xlsx', destinationPath: 'C:\\Drop\\payroll-final.xlsx', fileContent: Buffer.from('x').toString('base64'), requestedBy: 'alice' } as any);
      await q.runCycle();
      await errorLog.flush();
      const json = JSON.stringify(await Promise.all((await store.list()).rows.map(g => store.get(g.id))));
      expect(json).toContain('upload attempt failed');
      expect(json).not.toContain('payroll-final');
      expect(json).not.toContain('Drop');
    } finally {
      delete process.env.JOB_LOG_PATHS;
      log.mockRestore();
      await db.release();
      await errorLog.detach(store);
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('scrubPaths keeps the service routes and other text; logSafeText fingerprints download URLs in any text', () => {
    const env = { JOB_LOG_PATHS: 'hash' };
    expect(scrubPaths('GET /api/queue/files/12 and /dashboard/api/errors failed: ECONNREFUSED', [], env)).toBe('GET /api/queue/files/12 and /dashboard/api/errors failed: ECONNREFUSED');
    expect(scrubPaths('C:\\x\\y.txt', [], {})).toBe('C:\\x\\y.txt');
    expect(logSafeText('GET /api/devices/WEB01/download/C%3A%5CUsers%5Cbob%5Ca.docx failed: HTTP 404')).toMatch(/^GET \/api\/devices\/WEB01\/download\/<path \d+ chars, sha256:[0-9a-f]{12}> failed: HTTP 404$/);
  });
});

describe('JOB_LOG_PATHS=full (default)', () => {
  it('keeps the path, as the console prints it', async () => {
    const { raw } = await run('full', PATHS.windows, x => `Path does not exist on endpoint: ${x} (pathExists: false)`);
    expect(raw).toContain(JSON.stringify(PATHS.windows).slice(1, -1));
  });
});

describe('download paths never reach the store, whatever the mode', () => {
  it('a browser report cannot smuggle a download path through api, page, route or message', async () => {
    const store = new ErrorLogStore(':memory:', { maxGroups: 100, maxSamples: 5, retentionDays: 90 });
    await store.ready;
    await errorLog.detach();
    errorLog.attach(store);
    const app = express();
    const spy = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const h = registerDashboard(app, { port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false, errorLog: { store: () => store } });
    spy.mockRestore();
    try {
      const url = '/api/devices/WEB01/download/C%3A%5CUsers%5Cbob%5Csecret-plan.docx';
      const r = await request(app).post('/dashboard/api/client-errors').set('X-Authentik-Username', 'bob')
        .send({ kind: 'fetch', message: `GET ${url} failed: HTTP 404`, api: url, page: url, method: 'GET', status: 404 });
      expect(r.status).toBe(204);
      await errorLog.flush();
      const json = JSON.stringify(await Promise.all((await store.list({ sources: ['client'] })).rows.map(g => store.get(g.id))));
      expect(json).toContain('client');
      expect(json).not.toContain('secret-plan');
      expect(json).not.toContain('%5CUsers');
    } finally {
      await h.stop();
      await errorLog.detach(store);
      await store.close();
    }
  });
});
