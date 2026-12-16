/**
 * Error log settings (README "Configuration", .env.example):
 *   ERROR_LOG_DB_PATH         SQLite file (default DATA_DIR/errors.db; :memory: under NODE_ENV=test)
 *   ERROR_LOG_RETENTION_DAYS  groups not seen for this many days are deleted (default 90, 0 = keep)
 *   ERROR_LOG_MAX_GROUPS      distinct errors kept, least recently seen dropped first (default 2000)
 *   ERROR_LOG_MAX_SAMPLES     sample occurrences kept per error, newest first (default 5)
 */
import type { StoreLimits } from './store.js';
import { databasePath } from '../server/data-dir.js';

export const DEFAULT_RETENTION_DAYS = 90;
export const DEFAULT_MAX_GROUPS = 2000;
export const DEFAULT_MAX_SAMPLES = 5;

function intOf(raw: string | undefined, def: number, min: number, max: number, name: string, warnings: string[]): number {
  if (raw === undefined || raw.trim() === '') return def;
  const n = Number(raw.trim());
  if (!Number.isInteger(n) || n < min || n > max) {
    warnings.push(`${name}=${JSON.stringify(raw.slice(0, 20))} is not a whole number from ${min} to ${max}; using ${def}`);
    return def;
  }
  return n;
}

export interface ErrorLogConfig extends StoreLimits {
  dbPath: string;
  warnings: string[];
}

export function readErrorLogConfig(env: NodeJS.ProcessEnv = process.env): ErrorLogConfig {
  const warnings: string[] = [];
  return {
    dbPath: databasePath('ERROR_LOG_DB_PATH', env),
    retentionDays: intOf(env.ERROR_LOG_RETENTION_DAYS, DEFAULT_RETENTION_DAYS, 0, 3650, 'ERROR_LOG_RETENTION_DAYS', warnings),
    maxGroups: intOf(env.ERROR_LOG_MAX_GROUPS, DEFAULT_MAX_GROUPS, 10, 100_000, 'ERROR_LOG_MAX_GROUPS', warnings),
    maxSamples: intOf(env.ERROR_LOG_MAX_SAMPLES, DEFAULT_MAX_SAMPLES, 1, 50, 'ERROR_LOG_MAX_SAMPLES', warnings),
    warnings,
  };
}
