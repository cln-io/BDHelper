import { describe, expect, it } from '@jest/globals';
import fs from 'fs';
import path from 'path';
import { backgroundStartLine, configSummaryLines, readyLine } from '../../src/server/startup-banner.js';
import { DEFAULT_EXPIRES_IN_DAYS } from '../../src/queue/job-queue.js';

const BASE = { port: 3000, baseUrl: 'https://console.example.com', missing: [], allowExec: false, allowExecRaw: undefined, queueRetryDays: DEFAULT_EXPIRES_IN_DAYS, nodeEnv: 'production' };

describe('startup banner', () => {
  it('configuration in two lines: port + console, then credentials / exec / effective queue retry window', () => {
    const lines = configSummaryLines(BASE);
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe('⚙️  [STARTUP] port 3000, console https://console.example.com');
    expect(lines[1]).toContain('credentials present');
    expect(lines[1]).toContain('command execution disabled (ALLOW_EXEC=false)');
    expect(lines[1]).toContain('queue retry window 14 day(s)');
    expect(lines[1]).not.toContain('CORS');
    expect(configSummaryLines({ ...BASE, queueRetryDays: 1.5 })[1]).toContain('1.5 day(s)');
  });

  it('names missing credentials, enabled exec, and CORS only when the service adds it (development)', () => {
    const l = configSummaryLines({ ...BASE, missing: ['BITDEFENDER_MFA_SEED'], allowExec: true, allowExecRaw: 'true', nodeEnv: undefined })[1];
    expect(l).toContain('credentials MISSING: BITDEFENDER_MFA_SEED');
    expect(l).toContain('command execution ENABLED (ALLOW_EXEC=true)');
    expect(l).toContain('CORS open to every origin (NODE_ENV=unset)');
  });

  it('ready line', () => {
    expect(readyLine(3000, 1234.4)).toBe('✅ [STARTUP] ready on port 3000 in 1234 ms');
  });

  it('names the activity lane only when it is enabled', () => {
    expect(backgroundStartLine(false)).toContain('starting queue workers, the hostname index and the quarantine lane');
    expect(backgroundStartLine(false)).not.toContain('activity');
    expect(backgroundStartLine(true)).toContain('starting queue workers, the hostname index, the quarantine lane and the activity lane');
  });

  it('app.ts uses the helpers; no endpoint listing or feature list in the startup code', () => {
    const src = fs.readFileSync(path.join(process.cwd(), 'src/server/app.ts'), 'utf8');
    expect(src).toContain('queueRetryDays: this.fileQueue.defaultExpiresInDays');
    expect(src).toContain('backgroundStartLine(');
    for (const stale of ['Simplified API Endpoints', 'Environment Variables Required', 'Features:', 'API endpoints: http://localhost']) expect(src).not.toContain(stale);
    const entry = fs.readFileSync(path.join(process.cwd(), 'src/server/index.ts'), 'utf8');
    expect(entry).not.toContain('SERVER STARTED SUCCESSFULLY');
  });
});
