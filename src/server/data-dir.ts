/**
 * Where the databases live by default: DATA_DIR (the image sets /app/data, the data volume; unset = the
 * working directory, as before). Every store's default path goes through dataPath(); an explicit
 * *_DB_PATH still wins, and the stores that run in memory under NODE_ENV=test keep doing so.
 * Retrieved file content is stored as BLOBs inside queue.db and login-rejects.json sits next to
 * QUEUE_DB_PATH, so both follow the queue database.
 */
import fs from 'fs';
import path from 'path';

/** DATA_DIR (trimmed), else '.' (the working directory). */
export function dataDir(env: NodeJS.ProcessEnv = process.env): string {
  return (env.DATA_DIR || '').trim() || '.';
}

/** A file in DATA_DIR; without DATA_DIR exactly the old relative default (`./name`). */
export function dataPath(name: string, env: NodeJS.ProcessEnv = process.env): string {
  const dir = (env.DATA_DIR || '').trim();
  return dir ? path.join(dir, name) : `./${name}`;
}

export interface DatabaseFile {
  /** Short name for the log line. */
  name: string;
  /** Variable that overrides the path. */
  variable: string;
  /** File name in DATA_DIR. */
  file: string;
  /** :memory: under NODE_ENV=test when the variable is unset. */
  memoryInTest: boolean;
}

export const DATABASE_FILES: readonly DatabaseFile[] = [
  { name: 'queue', variable: 'QUEUE_DB_PATH', file: 'queue.db', memoryInTest: false },
  { name: 'dashboard', variable: 'DASHBOARD_DB_PATH', file: 'dashboard.db', memoryInTest: true },
  { name: 'quarantine', variable: 'QUARANTINE_DB_PATH', file: 'quarantine.db', memoryInTest: true },
  { name: 'inventory', variable: 'INVENTORY_DB_PATH', file: 'inventory.db', memoryInTest: true },
  { name: 'presence', variable: 'PRESENCE_DB_PATH', file: 'presence.db', memoryInTest: true },
  { name: 'errors', variable: 'ERROR_LOG_DB_PATH', file: 'errors.db', memoryInTest: true },
  { name: 'activity', variable: 'ACTIVITY_DB_PATH', file: 'activity.db', memoryInTest: true },
  { name: 'tags', variable: 'TAGS_DB_PATH', file: 'tags.db', memoryInTest: true },
  { name: 'rules', variable: 'RULES_DB_PATH', file: 'rules.db', memoryInTest: true },
  { name: 'digest', variable: 'DIGEST_DB_PATH', file: 'digest.db', memoryInTest: true },
];

/** Resolved path of one database: explicit variable, else :memory: in tests (where the store did so), else DATA_DIR/file. */
export function databasePath(variable: string, env: NodeJS.ProcessEnv = process.env): string {
  const spec = DATABASE_FILES.find(d => d.variable === variable);
  if (!spec) throw new Error(`unknown database variable ${variable}`);
  const explicit = (env[variable] || '').trim();
  if (explicit) return explicit;
  if (spec.memoryInTest && env.NODE_ENV === 'test') return ':memory:';
  return dataPath(spec.file, env);
}

export function isMemoryPath(p: string): boolean {
  return p === ':memory:' || p.startsWith('file::memory:');
}

function writable(dir: string): boolean {
  try {
    fs.accessSync(dir, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * The startup report: one line with every database's resolved path, and the warnings: DATA_DIR missing
 * or not writable, a database directory that is not writable, and (NODE_ENV=production) a database
 * outside DATA_DIR, i.e. not on the data volume and lost with the container.
 */
export function describeDataPaths(env: NodeJS.ProcessEnv = process.env): { line: string; warnings: string[] } {
  const dir = dataDir(env);
  const absDir = path.resolve(dir);
  const warnings: string[] = [];
  if (!fs.existsSync(absDir)) warnings.push(`DATA_DIR ${dir} does not exist: databases cannot be created there`);
  else if (!writable(absDir)) warnings.push(`DATA_DIR ${dir} is not writable: databases cannot be created or changed there`);
  const parts: string[] = [];
  const checked = new Set<string>([absDir]);
  for (const d of DATABASE_FILES) {
    const p = databasePath(d.variable, env);
    const explicit = (env[d.variable] || '').trim() !== '';
    parts.push(`${d.name}=${p}${explicit ? ` (${d.variable})` : ''}`);
    if (isMemoryPath(p)) continue;
    const abs = path.resolve(p);
    const parent = path.dirname(abs);
    if (!checked.has(parent)) {
      checked.add(parent);
      if (fs.existsSync(parent) && !writable(parent)) warnings.push(`${d.variable}: directory ${parent} is not writable`);
    }
    if (env.NODE_ENV === 'production' && path.relative(absDir, abs).startsWith('..')) {
      warnings.push(`${d.variable}=${p} is outside DATA_DIR ${dir}: that database is not on the data volume and is lost when the container is replaced`);
    }
  }
  return { line: `databases (DATA_DIR=${dir}): ${parts.join(', ')}`, warnings };
}

/** Log the startup report ([data] prefix; warnings at warn level, visible at LOG_LEVEL=info). */
export function logDataPaths(env: NodeJS.ProcessEnv = process.env): void {
  const { line, warnings } = describeDataPaths(env);
  console.log(`[data] ${line}`);
  for (const w of warnings) console.warn(`⚠️ [data] ${w}`);
}
