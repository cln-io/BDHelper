/**
 * Fail fast on missing paths: error classification, shell existence precheck, quoted-path
 * normalization, and log-safe output of user commands/paths.
 */
import { JobDatabase } from '../../src/queue/job-queue.js';
import { FileRetrievalQueue, classifyRetrievalError, permanentAfterTimeouts } from '../../src/queue/file-retrieval-queue.js';
import {
  buildPathExistsCommand, parsePathExists, validateRemotePath, PATH_MISSING_PREFIX,
} from '../../src/orchestrator/remote-session-orchestrator.js';
import { normalizeRemotePath } from '../../src/orchestrator/remote-path.js';
import { fingerprint, logSensitive } from '../../src/server/log-safe.js';
import { logSafeUrl } from '../../src/server/app.js';

describe('classifyRetrievalError', () => {
  it.each([
    'Path does not exist on endpoint: C:\\x.txt (pathExists: false)',
    'File not found', 'No such file or directory', 'Cannot find path', 'Access denied', 'Permission denied',
    'EISDIR: is a directory', 'path is invalid', 'Invalid file path: ".." segments are not allowed',
  ])('permanent: %s', m => expect(classifyRetrievalError(m)).toBe('permanent'));

  it.each([
    'Device HOST1 is offline', 'WebSocket authentication failed', 'Keystroke was not acknowledged by the server',
    'Timed out waiting for stream-start ack', 'Remote shell is closed (transport close)',
  ])('retryable: %s', m => expect(classifyRetrievalError(m)).toBe('retryable'));

  it('download-ready timeouts are counted separately', () => {
    expect(classifyRetrievalError('Download-ready notification not received from GravityZone. ...')).toBe('download_timeout');
    expect(permanentAfterTimeouts({})).toBe(3);
    expect(permanentAfterTimeouts({ DOWNLOAD_PERMANENT_AFTER_TIMEOUTS: '5' })).toBe(5);
    expect(permanentAfterTimeouts({ DOWNLOAD_PERMANENT_AFTER_TIMEOUTS: '0' })).toBe(3);
  });
});

describe('path existence precheck', () => {
  it('builds a PowerShell Test-Path with a single-quoted literal', () => {
    expect(buildPathExistsCommand('C:/Users/jdoe/My Docs/a.txt', 'powershell'))
      .toBe("Test-Path -LiteralPath 'C:\\Users\\jdoe\\My Docs\\a.txt'");
    expect(buildPathExistsCommand('C:\\x\\a.txt', 'unknown')).toBe("Test-Path -LiteralPath 'C:\\x\\a.txt'");
  });

  it('builds a POSIX test -e with markers', () => {
    expect(buildPathExistsCommand('/home/u/a b.txt', 'posix')).toBe("test -e '/home/u/a b.txt' && echo __EXISTS__ || echo __MISSING__");
    expect(buildPathExistsCommand('/etc/hosts', 'unknown')).toBe("test -e '/etc/hosts' && echo __EXISTS__ || echo __MISSING__");
    expect(buildPathExistsCommand('C:\\x', 'cmd')).toBe('if exist "C:\\x" (echo __EXISTS__) else (echo __MISSING__)');
  });

  it('rejects unsafe paths through the same allowlist', () => {
    expect(() => buildPathExistsCommand("/tmp/a'; rm -rf /", 'posix')).toThrow(/Invalid file path/);
    expect(() => buildPathExistsCommand('C:\\x\\$(calc)', 'powershell')).toThrow(/Invalid file path/);
  });

  it('parses only whole result lines (never the echoed command)', () => {
    expect(parsePathExists('True\n', 'powershell')).toBe(true);
    expect(parsePathExists('\r\nFalse\r\n', 'powershell')).toBe(false);
    expect(parsePathExists("test -e '/x' && echo __EXISTS__ || echo __MISSING__\n__MISSING__\n", 'posix')).toBe(false);
    expect(parsePathExists('__EXISTS__', 'posix')).toBe(true);
    expect(parsePathExists("test -e '/x' && echo __EXISTS__ || echo __MISSING__", 'posix')).toBeNull();
    expect(parsePathExists('weird output', 'unknown')).toBeNull();
  });
});

describe('normalizeRemotePath', () => {
  it('strips one pair of matching surrounding quotes', () => {
    expect(normalizeRemotePath('"C:\\Users\\jdoe\\Desktop\\report.docx"')).toBe('C:\\Users\\jdoe\\Desktop\\report.docx');
    expect(normalizeRemotePath("  '/home/u/x'  ")).toBe('/home/u/x');
    expect(normalizeRemotePath('""/x""')).toBe('"/x"');
  });

  it('passes unquoted and unbalanced input through (then rejected by the allowlist)', () => {
    expect(normalizeRemotePath('  /home/u/x ')).toBe('/home/u/x');
    expect(normalizeRemotePath('"/home/u/x')).toBe('"/home/u/x');
    expect(normalizeRemotePath('"/home/u/x\'')).toBe('"/home/u/x\'');
    expect(normalizeRemotePath(42)).toBe(42);
    expect(() => validateRemotePath('"/home/u/x')).toThrow(/Invalid file path/);
    expect(() => validateRemotePath('"/home/u/"x""')).toThrow(/Invalid file path/);
  });

  it('validateRemotePath accepts and returns the unquoted path', () => {
    expect(validateRemotePath('"C:\\x\\a.txt"')).toBe('C:\\x\\a.txt');
    expect(validateRemotePath("'/tmp/a'")).toBe('/tmp/a');
  });
});

describe('log-safe output', () => {
  const saved = process.env.LOG_LEVEL;
  afterEach(() => {
    if (saved === undefined) delete process.env.LOG_LEVEL;
    else process.env.LOG_LEVEL = saved;
  });

  it('logs length + sha256 prefix at info, the text only at trace', () => {
    const spy = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      process.env.LOG_LEVEL = 'info';
      logSensitive('cmd', 'Get-Secret -Name x');
      expect(spy.mock.calls.flat().join(' ')).not.toContain('Get-Secret');
      expect(spy.mock.calls[0][0]).toMatch(/^cmd \(18 chars, sha256:[0-9a-f]{12}\)$/);
      spy.mockClear();
      process.env.LOG_LEVEL = 'trace';
      logSensitive('cmd', 'Get-Secret -Name x');
      expect(spy.mock.calls.flat().join(' ')).toContain('Get-Secret');
    } finally {
      spy.mockRestore();
    }
    expect(fingerprint('abc')).toBe('3 chars, sha256:ba7816bf8f01');
  });

  it('fingerprints the remote path in download URLs', () => {
    const u = logSafeUrl('/api/devices/HOST1/download/C%3A%5CUsers%5Cjdoe%5Csecret.docx?format=json');
    expect(u).toMatch(/^\/api\/devices\/HOST1\/download\/<path \d+ chars, sha256:[0-9a-f]{12}>\?format=json$/);
    expect(logSafeUrl('/api/queue/stats')).toBe('/api/queue/stats');
  });
});

describe('FileRetrievalQueue fail-fast', () => {
  let db: JobDatabase;
  const device = { protectedEntityId: 'pe1', endpointId: 'ep1', name: 'HOST1', fqdn: null, ip: null, os: null,
    isOnline: true, lastSync: null, powerState: null, remoteAccessCapable: true, matchedBy: 'exact' as const };
  const client = () => ({ resolve: jest.fn(async () => device), isOnline: jest.fn(async () => true) } as any);
  const failingOrch = (error: string) => ({
    executeOperations: jest.fn(async () => [{ success: false, fileName: 'a', fileSize: 0, fileContent: Buffer.alloc(0), error }])
  } as any);

  beforeEach(async () => {
    db = new JobDatabase(':memory:');
    await db.ready;
  });
  afterEach(async () => {
    await db.release();
    delete process.env.DOWNLOAD_PERMANENT_AFTER_TIMEOUTS;
  });

  it('a missing path (PermanentJobError) fails the job after one attempt and keeps the error', async () => {
    const msg = `${PATH_MISSING_PREFIX} C:\\nope.txt (pathExists: false)`;
    const orch = failingOrch(msg);
    const q = new FileRetrievalQueue(client(), orch, { db, storage: null });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '"C:\\nope.txt"', requestedBy: 't' });
    expect((await q.getJob(id))?.payload.filePath).toBe('C:\\nope.txt'); // quotes stripped at submit
    await q.runCycle();
    const job = await q.getJob(id);
    expect(job).toMatchObject({ status: 'failed', attempts: 1, error: msg });
    expect(orch.executeOperations).toHaveBeenCalledTimes(1);
  });

  it('a transient error stays pending for a retry', async () => {
    const q = new FileRetrievalQueue(client(), failingOrch('Keystroke was not acknowledged by the server'), { db, storage: null });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't' });
    await q.runCycle();
    expect((await q.getJob(id))?.status).toBe('pending');
  });

  it('fails permanently after N download-ready timeouts in a row while the host is online', async () => {
    process.env.DOWNLOAD_PERMANENT_AFTER_TIMEOUTS = '2';
    const q = new FileRetrievalQueue(client(), failingOrch('Download-ready notification not received from GravityZone.'), { db, storage: null });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't' });
    await q.runCycle();
    let job = await q.getJob(id);
    expect(job).toMatchObject({ status: 'pending', payload: { downloadTimeouts: 1 } });
    await db.run('UPDATE jobs SET next_attempt = ? WHERE id = ?', [new Date(Date.now() - 1000).toISOString(), id]);
    await q.runCycle();
    job = await q.getJob(id);
    expect(job?.status).toBe('failed');
    expect(job?.error).toMatch(/not received in 2 consecutive attempts .* no remoteAccessUploadFinished frame arrived/);
  });
});
