/**
 * DATA_DIR: every database default lands in it, an explicit *_DB_PATH wins, :memory: under NODE_ENV=test
 * stays, and the startup report names every file and warns about databases off the data volume.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { DATABASE_FILES, dataPath, databasePath, describeDataPaths } from '../../src/server/data-dir.js';
import { readErrorLogConfig } from '../../src/errorlog/config.js';
import { readQuarantineDbPath } from '../../src/dashboard/quarantine-store.js';
import { defaultPresenceDbPath } from '../../src/inventory/presence-history.js';
import { LoginRejectCounter } from '../../src/server/login-reject-counter.js';

const PROD = { NODE_ENV: 'production' };

describe('DATA_DIR', () => {
  it('without DATA_DIR every default is the old ./<file>', () => {
    for (const d of DATABASE_FILES) expect(databasePath(d.variable, PROD)).toBe(`./${d.file}`);
    expect(dataPath('x.db', {})).toBe('./x.db');
  });

  it('with DATA_DIR every default is DATA_DIR/<file>', () => {
    const env = { ...PROD, DATA_DIR: '/app/data' };
    expect(Object.fromEntries(DATABASE_FILES.map(d => [d.variable, databasePath(d.variable, env)]))).toEqual({
      QUEUE_DB_PATH: '/app/data/queue.db',
      DASHBOARD_DB_PATH: '/app/data/dashboard.db',
      QUARANTINE_DB_PATH: '/app/data/quarantine.db',
      INVENTORY_DB_PATH: '/app/data/inventory.db',
      PRESENCE_DB_PATH: '/app/data/presence.db',
      ERROR_LOG_DB_PATH: '/app/data/errors.db',
      ACTIVITY_DB_PATH: '/app/data/activity.db',
      TAGS_DB_PATH: '/app/data/tags.db',
      RULES_DB_PATH: '/app/data/rules.db',
      DIGEST_DB_PATH: '/app/data/digest.db',
    });
    // the stores' own readers go through it
    expect(readErrorLogConfig(env).dbPath).toBe('/app/data/errors.db');
    expect(readQuarantineDbPath(env)).toBe('/app/data/quarantine.db');
    expect(defaultPresenceDbPath(env)).toBe('/app/data/presence.db');
  });

  it('an explicit *_DB_PATH wins (trimmed); an empty one counts as unset', () => {
    const env = { ...PROD, DATA_DIR: '/app/data', ERROR_LOG_DB_PATH: ' /elsewhere/e.db ', QUEUE_DB_PATH: '' };
    expect(databasePath('ERROR_LOG_DB_PATH', env)).toBe('/elsewhere/e.db');
    expect(databasePath('QUEUE_DB_PATH', env)).toBe('/app/data/queue.db');
  });

  it('NODE_ENV=test keeps :memory: for the stores that used it (the queue keeps its file default)', () => {
    const env = { NODE_ENV: 'test', DATA_DIR: '/app/data' };
    for (const d of DATABASE_FILES) {
      expect(databasePath(d.variable, env)).toBe(d.variable === 'QUEUE_DB_PATH' ? '/app/data/queue.db' : ':memory:');
    }
    expect(databasePath('INVENTORY_DB_PATH', { ...env, INVENTORY_DB_PATH: '/x/inv.db' })).toBe('/x/inv.db');
  });

  it('login-rejects.json follows the queue database into DATA_DIR', () => {
    const c = LoginRejectCounter.fromEnv({ ...PROD, DATA_DIR: '/app/data' }) as unknown as { filePath: string | null };
    expect(c.filePath).toBe('/app/data/login-rejects.json');
  });

  describe('startup report', () => {
    let dir: string;
    beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'data-dir-')); });
    afterEach(() => { fs.chmodSync(dir, 0o700); fs.rmSync(dir, { recursive: true, force: true }); });

    it('one line with every resolved path; no warning when all are in a writable DATA_DIR', () => {
      const r = describeDataPaths({ ...PROD, DATA_DIR: dir, ERROR_LOG_DB_PATH: path.join(dir, 'errors.db') });
      expect(r.line).toBe(`databases (DATA_DIR=${dir}): queue=${dir}/queue.db, dashboard=${dir}/dashboard.db, quarantine=${dir}/quarantine.db, `
        + `inventory=${dir}/inventory.db, presence=${dir}/presence.db, errors=${dir}/errors.db (ERROR_LOG_DB_PATH), activity=${dir}/activity.db, tags=${dir}/tags.db, rules=${dir}/rules.db, digest=${dir}/digest.db`);
      expect(r.warnings).toEqual([]);
    });

    it('warns (production) when a database lies outside DATA_DIR, and when DATA_DIR is missing or read-only', () => {
      const outside = describeDataPaths({ ...PROD, DATA_DIR: dir, ERROR_LOG_DB_PATH: './errors.db' });
      expect(outside.warnings).toEqual([expect.stringMatching(/^ERROR_LOG_DB_PATH=\.\/errors\.db is outside DATA_DIR .*lost when the container is replaced/)]);
      // not in development
      expect(describeDataPaths({ NODE_ENV: 'development', DATA_DIR: dir, ERROR_LOG_DB_PATH: './errors.db' }).warnings).toEqual([]);
      expect(describeDataPaths({ ...PROD, DATA_DIR: path.join(dir, 'missing') }).warnings[0]).toMatch(/DATA_DIR .*missing does not exist/);
      if (process.getuid?.() !== 0) {
        fs.chmodSync(dir, 0o500);
        expect(describeDataPaths({ ...PROD, DATA_DIR: dir }).warnings[0]).toMatch(/DATA_DIR .* is not writable/);
      }
    });
  });
});
