/**
 * Fixture databases for the CLI tests: created in a temp DATA_DIR by the real store classes (so the schema is the
 * server's own), closed, then seeded with node:sqlite. Never the real inventory.db / queue.db.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import http from 'node:http';
import { DashboardStore } from '../../src/dashboard/store';
import { JobDatabase } from '../../src/queue/job-queue';
import { InventoryStore } from '../../src/inventory/store';
import { QuarantineStore } from '../../src/dashboard/quarantine-store';
import { ErrorLogStore } from '../../src/errorlog/store';
import type { CliIo } from '../../src/cli/common';
import { runCli } from '../../src/cli/commands';

/** Values that must never appear in any CLI output. */
export const SECRETS = {
  password: 'S3cretPassw0rd!xyz',
  seed: 'JBSWY3DPEHPK3PXPJBSWY3DP',
  apiKey: 'apikey-0123456789abcdef0123456789abcdef',
  diagnose: 'diagtoken-feedfacecafebeef0011223344',
  smtp: 'smtp-pass-9f8e7d6c5b4a',
  archive: 'archive-pw-1234',
  csrf: 'csrf-0a1b2c3d4e5f60718293a4b5c6d7e8f9',
  cookie: 'phpsess-abcdef0123456789abcdef',
};

export interface Fixture { dir: string; secretsDir: string; env: NodeJS.ProcessEnv; cleanup: () => void }

export async function makeFixture(): Promise<Fixture> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bdhelper-cli-'));
  const data = path.join(dir, 'data');
  const secretsDir = path.join(dir, 'secrets');
  fs.mkdirSync(data); fs.mkdirSync(secretsDir);
  // Docker-secret style: BITDEFENDER_MFA_SEED filled from a same-named file, the API key from a path-valued variable
  fs.writeFileSync(path.join(secretsDir, 'BITDEFENDER_MFA_SEED'), `${SECRETS.seed}\n`);
  fs.writeFileSync(path.join(secretsDir, 'BD_API_KEY'), SECRETS.apiKey);
  fs.writeFileSync(path.join(secretsDir, 'ca.pem'), '-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n');

  const dash = new DashboardStore(path.join(data, 'dashboard.db')); await dash.ready; await dash.close();
  const q = new JobDatabase(path.join(data, 'queue.db')); await q.ready; await q.release();
  const inv = new InventoryStore(path.join(data, 'inventory.db'), { presence: { enabled: false }, presenceDbPath: path.join(data, 'presence.db') }); await inv.ready; await inv.close();
  const qs = new QuarantineStore(path.join(data, 'quarantine.db')); await qs.ready; await qs.close();
  const es = new ErrorLogStore(path.join(data, 'errors.db'), { maxGroups: 100, maxSamples: 5, retentionDays: 30 }); await es.ready; await es.close();

  const now = new Date().toISOString();
  const w = (file: string, sql: string, ...rows: unknown[][]): void => {
    const db = new DatabaseSync(path.join(data, file));
    db.exec('PRAGMA foreign_keys = OFF');
    const st = db.prepare(sql);
    for (const r of rows) st.run(...(r as Array<string | number | null>));
    db.close();
  };
  w('dashboard.db', `INSERT INTO file_requests (id, host_query, hostname, endpoint_id, file_path, reason, requested_by_username, requested_by_email, created_at, updated_at, status, queue_job_id, attempts, last_error, file_size)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ['aaaaaaaa-1111-2222-3333-444444444444', 'WS-01', 'WS-01', 'ep1', 'C:\\Temp\\evil.exe', 'triage', 'alice', 'alice@example.org', now, now, 'completed', 'job-1', 1, null, 1234],
  ['bbbbbbbb-1111-2222-3333-444444444444', 'WS-02', 'WS-02', 'ep2', 'C:\\x.txt', null, 'bob', null, now, now, 'failed', 'job-2', 3, `login failed csrfToken=${SECRETS.csrf}`, null]);
  w('dashboard.db', 'INSERT INTO file_request_events (request_id, at, actor_username, type, detail) VALUES (?, ?, ?, ?, ?)',
    ['aaaaaaaa-1111-2222-3333-444444444444', now, 'alice', 'created', `{"note":"cookie PHPSESSID=${SECRETS.cookie}"}`],
    ['mcp:1', now, 'alice', 'mcp_tool_call', JSON.stringify({ tool: 'list_incidents', outcome: 'ok', ms: 120 })],
    ['mcp:2', now, 'bob', 'mcp_tool_call', JSON.stringify({ tool: 'get_host', outcome: 'error', code: 'not_found', ms: 40, args_preview: `{"host":"${SECRETS.password}"}` })]);
  w('dashboard.db', `INSERT INTO pending_actions (id, type, status, target, params, changes, reason, proposer_username, proposer_uid, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ['act-1', 'incident_note', 'pending', '{"incident":"0123456789abcdef01234567"}', `{"note":"${SECRETS.diagnose}"}`, '[]', 'asked', 'alice', 'u1', now, now]);
  w('queue.db', `INSERT INTO jobs (id, kind, device_id, requested_by, status, attempts, max_attempts, created_at, next_attempt, expires_at, completed_at, payload, content, content_size)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ['job-1', 'file_retrieval', 'ep1', 'alice', 'completed', 1, 5, now, now, now, now, '{}', Buffer.from(`FILE CONTENT ${SECRETS.archive}`), 1234]);
  w('inventory.db', `INSERT INTO endpoints (protected_entity_id, endpoint_id, name, name_lc, fqdn, ip, os, is_online, has_remote_access, raw, first_seen, last_seen)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ['pe1', 'ep1', 'WS-01', 'ws-01', 'ws-01.corp.example', '10.0.0.1', 'Windows 11', 1, 1, '{}', now, now],
  ['pe2', 'ep2', 'SRV-DB', 'srv-db', null, '10.0.0.2', 'Linux', 0, 0, '{}', now, now]);
  w('inventory.db', 'INSERT OR REPLACE INTO inventory_state (lane, last_ok_at, last_finished_at, rows_seen, last_error) VALUES (?, ?, ?, ?, ?)', ['endpoints', now, now, 2, null]);
  w('errors.db', `INSERT INTO error_groups (id, source, severity, pattern, title, count, first_seen, last_seen, first_version, last_version)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ['grp1', 'server', 'error', 'p', `Login failed for https://gz.corp.example/x with ${SECRETS.password}`, 3, now, now, '1.0.1', '1.0.1']);

  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    NODE_ENV: 'production',
    DATA_DIR: data,
    SECRETS_DIR: secretsDir,
    PORT: '1', // nothing listens: live checks degrade
    BITDEFENDER_BASE_URL: 'https://gz.corp.example',
    BITDEFENDER_USERNAME: 'svc-bdhelper@corp.example',
    BITDEFENDER_PASSWORD: Buffer.from(SECRETS.password).toString('base64'),
    BITDEFENDER_MFA_SEED: '',
    BITDEFENDER_API_KEY: path.join(secretsDir, 'BD_API_KEY'),
    NODE_EXTRA_CA_CERTS: path.join(secretsDir, 'ca.pem'),
    DIAGNOSE_TOKEN: SECRETS.diagnose,
    ALLOW_DIAGNOSE: 'true',
    SMTP_SERVER: 'mail.corp.example',
    SMTP_PASSWORD: SECRETS.smtp,
    DOWNLOAD_ARCHIVE_PASSWORD: SECRETS.archive,
    EMAIL_FROM_ADDRESS: 'bdhelper@corp.example',
  };
  return { dir, secretsDir, env, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

export interface RunResult { code: number; out: string; err: string }

export async function run(argv: string[], env: NodeJS.ProcessEnv, extra: Partial<CliIo> = {}): Promise<RunResult> {
  let out = ''; let err = '';
  const code = await runCli(argv, { env, out: t => { out += t; }, err: t => { err += t; }, readStdin: async () => '', color: false, ...extra });
  return { code, out, err };
}

/** A loopback HTTP server answering from a route table; records the requests it saw. */
export interface MockServer { url: string; port: number; seen: Array<{ method: string; url: string; headers: http.IncomingHttpHeaders; body: string }>; close: () => Promise<void> }

export async function mockServer(routes: Record<string, (body: string, req: http.IncomingMessage) => { status?: number; body: unknown }>): Promise<MockServer> {
  const seen: MockServer['seen'] = [];
  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      seen.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers, body });
      const key = `${req.method} ${(req.url ?? '').split('?')[0]}`;
      const h = routes[key];
      const r = h ? h(body, req) : { status: 404, body: { error: 'not found' } };
      res.writeHead(r.status ?? 200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(r.body));
    });
  });
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', () => resolve()));
  const port = (srv.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}`, port, seen, close: () => new Promise(resolve => { srv.closeAllConnections(); srv.close(() => resolve()); }) };
}
