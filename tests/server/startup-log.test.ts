/**
 * The startup log of a mocked boot (EDR client mocked, every database in memory, nothing leaves the process): short,
 * one line per fact, no endpoint listing (the API is documented at /api-docs).
 */
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import { EDRAPIServer } from '../../src/server/api-server.js';
import { logDataPaths } from '../../src/server/data-dir.js';

jest.mock('swagger-jsdoc');
jest.mock('../../src/server/swagger-config.js');
jest.mock('../../src/client/edr-client.js');

const ENV: Record<string, string> = {
  NODE_ENV: 'test',
  PORT: '0',
  QUEUE_DB_PATH: ':memory:',
  CONSOLE_SESSION_PERSIST: 'false',
  BITDEFENDER_BASE_URL: 'https://console.example.com',
  BITDEFENDER_USERNAME: 'test-user',
  BITDEFENDER_PASSWORD: 'dGVzdC1wYXNzd29yZA==',
  BITDEFENDER_MFA_SEED: 'JBSWY3DPEHPK3PXP'
};
/** The mocked boot stays well under this (the login step trace of a real login comes on top). */
const LINE_BUDGET = 40;

let saved: Record<string, string | undefined>;
let dir: string;
let server: EDRAPIServer | undefined;

beforeEach(() => {
  saved = {};
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bdh-startup-'));
  for (const [k, v] of Object.entries({ ...ENV, DATA_DIR: dir })) { saved[k] = process.env[k]; process.env[k] = v; }
});

afterEach(async () => {
  if (server) await server.stop().catch(() => undefined);
  server = undefined;
  jest.restoreAllMocks();
  for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  fs.rmSync(dir, { recursive: true, force: true });
});

async function boot(): Promise<string[]> {
  const out: string[] = [];
  const cap = (...a: unknown[]) => { for (const l of a.map(String).join(' ').split('\n')) out.push(l); };
  jest.spyOn(console, 'log').mockImplementation(cap);
  jest.spyOn(console, 'warn').mockImplementation(cap);
  jest.spyOn(console, 'error').mockImplementation(cap);
  logDataPaths(); // index.ts prints this before constructing the server
  server = new EDRAPIServer();
  const s = server as any;
  s.remoteShell = { check: jest.fn(async () => undefined), start: jest.fn(), stop: jest.fn(), pauseReason: () => null, get: () => null, isEnforced: () => true };
  s.edrClient.isAuthenticated.mockReturnValue(true);
  s.edrClient.ensureSession.mockResolvedValue(undefined);
  await server.start();
  // the boot login runs after listening; wait for the background start line
  // (bounded at 4 s, inside the test timeout: a busy machine is slow to get there, the condition decides, not a fixed time)
  for (const end = Date.now() + 4_000; Date.now() < end && !out.some(l => l.includes('Console session OK'));) await new Promise(r => setTimeout(r, 20));
  const stopAt = out.findIndex(l => l.includes('[SHUTDOWN]'));
  return stopAt >= 0 ? out.slice(0, stopAt) : out.slice();
}

describe('startup log of a mocked boot', () => {
  it(`stays under ${LINE_BUDGET} lines, has every fact once and no endpoint listing`, async () => {
    const out = await boot();
    const text = out.join('\n');
    expect(out.length).toBeLessThan(LINE_BUDGET);
    // no endpoint listing, no environment help, no feature list, no second summary block
    expect(text).not.toMatch(/^\s+(GET|POST|PUT|DELETE)\s+\/(api|health)/m);
    for (const stale of ['Simplified API Endpoints', 'Environment Variables Required', 'Security Environment Variables', 'Features:', 'SERVER STARTED', 'localhost:']) expect(text).not.toContain(stale);
    // the facts, once each
    const once = (re: RegExp) => expect(out.filter(l => re.test(l))).toHaveLength(1);
    once(/^\[data\] databases \(DATA_DIR=/);
    once(/^API docs at \/api-docs \(Scalar\)/);
    once(/^\[dashboard\] /);
    once(/\[setup\] interactive setup page at/);
    once(/^🏷️ {2}\[STARTUP\] /);
    once(/\[STARTUP\] port \d+, console https:\/\/console\.example\.com$/);
    once(/\[STARTUP\] credentials present .*command execution disabled \(ALLOW_EXEC=false\); queue retry window 14 day\(s\)$/);
    once(/^✅ \[STARTUP\] ready on port \d+ in \d+ ms$/);
    once(/\[STARTUP\] Console session OK: starting queue workers/);
    // the ready line names the real port (PORT=0: the OS picks one)
    const ready = out.find(l => l.startsWith('✅ [STARTUP] ready on port'))!;
    expect(ready).not.toContain('port 0 ');
  });

  // Express 5 passes a listen error to app.listen's callback instead of throwing it
  it('a port already in use fails the start (EADDRINUSE) instead of logging a ready line', async () => {
    const blocker = net.createServer();
    await new Promise<void>(r => blocker.listen(0, r));
    try {
      process.env.PORT = String((blocker.address() as net.AddressInfo).port);
      await expect(boot()).rejects.toMatchObject({ code: 'EADDRINUSE' });
    } finally {
      await new Promise(r => blocker.close(r));
    }
  });
});
