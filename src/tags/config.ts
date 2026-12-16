/**
 * Bulk tag editor settings (environment):
 *   TAGS_WRITE_ENABLED              default true; false = every tag write route answers 403 tags_write_disabled and no
 *                                   operation is started or continued (a running one waits, it is not lost)
 *   TAGS_BATCH_SIZE                 hosts per write + read-back batch after the canary (default 50, 1..100)
 *   TAGS_VERIFY_TIMEOUT_SEC         read-back wait per batch (default 90, 15..900)
 *   TAGS_MAX_HOSTS_PER_OPERATION    hard cap of one operation (default 2000, 1..10000)
 *   TAGS_OPERATION_RETENTION_DAYS   finished operations kept (default 365; 0 = forever)
 *   TAGS_DB_PATH                    the operations database (default DATA_DIR/tags.db; :memory: under NODE_ENV=test)
 */
import { databasePath } from '../server/data-dir.js';

export interface TagsConfig {
  writeEnabled: boolean;
  batchSize: number;
  verifyTimeoutSec: number;
  /** Seconds before the first read-back and between read-backs (5; tests shorten it). */
  verifyPollSec: number;
  maxHosts: number;
  retentionDays: number;
  dbPath: string;
  /** Preview token lifetime (10 minutes). */
  previewTtlMs: number;
}

function envInt(env: NodeJS.ProcessEnv, name: string, def: number, min: number, max: number): number {
  const raw = (env[name] || '').trim();
  if (!raw) return def;
  const n = Number(raw);
  if (!Number.isInteger(n)) {
    console.warn(`⚠️ [tags] ${name}=${JSON.stringify(raw.slice(0, 20))} is not a whole number: using ${def}`);
    return def;
  }
  if (n < min || n > max) {
    const c = Math.min(Math.max(n, min), max);
    console.warn(`⚠️ [tags] ${name}=${n} is outside ${min}..${max}: using ${c}`);
    return c;
  }
  return n;
}

export function readTagsConfig(env: NodeJS.ProcessEnv = process.env): TagsConfig {
  const we = (env.TAGS_WRITE_ENABLED || '').trim().toLowerCase();
  return {
    writeEnabled: !(we === 'false' || we === '0' || we === 'no' || we === 'off'),
    batchSize: envInt(env, 'TAGS_BATCH_SIZE', 50, 1, 100),
    verifyTimeoutSec: envInt(env, 'TAGS_VERIFY_TIMEOUT_SEC', 90, 15, 900),
    verifyPollSec: 5,
    maxHosts: envInt(env, 'TAGS_MAX_HOSTS_PER_OPERATION', 2000, 1, 10000),
    retentionDays: envInt(env, 'TAGS_OPERATION_RETENTION_DAYS', 365, 0, 36500),
    dbPath: databasePath('TAGS_DB_PATH', env),
    previewTtlMs: 10 * 60_000,
  };
}
