/**
 * The CLI's only way into the service's SQLite files: node:sqlite opened READ-ONLY (`readOnly: true`, plus
 * `PRAGMA query_only`), never created when missing, no migration, no checkpoint, no VACUUM. The running server keeps
 * the same files open in WAL mode; a read-only reader never blocks its writer.
 *
 * The stores' own classes are not used here: their constructors create tables and migrate (a write).
 */
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { DATABASE_FILES, databasePath, dataDir, isMemoryPath } from '../server/data-dir.js';
import { readStoragePolicy } from '../queue/storage.js';

export type Db = DatabaseSync;
export type Row = Record<string, unknown>;

/** Opens a database file read-only; null with the reason when there is nothing to read. */
export function openReadOnly(file: string): { db: Db | null; note: string | null } {
  if (isMemoryPath(file)) return { db: null, note: 'in memory (nothing persisted to read)' };
  if (!fs.existsSync(file)) return { db: null, note: 'the file does not exist yet (the server creates it on first use)' };
  try {
    // A WAL database that no process has open has no -wal / -shm next to it (the last connection removes them).
    // A plain read-only open would create both (the shared-memory index); `immutable=1` reads the file as it is and
    // creates nothing. With the server running the sidecars exist and the normal read-only open shares them.
    const idle = !fs.existsSync(`${file}-wal`) && !fs.existsSync(`${file}-shm`);
    const target = idle ? new URL(`${pathToFileURL(file).href}?immutable=1`) : file;
    const db = new DatabaseSync(target, { readOnly: true });
    db.exec('PRAGMA query_only = 1; PRAGMA busy_timeout = 3000;');
    return { db, note: null };
  } catch (e) {
    return { db: null, note: `cannot be opened read-only (${(e as { code?: string }).code ?? (e instanceof Error ? e.message : 'error')})` };
  }
}

/** Opens the database of a DATABASE_FILES variable (QUEUE_DB_PATH, ...) read-only. */
export function openNamed(variable: string, env: NodeJS.ProcessEnv): { path: string; db: Db | null; note: string | null } {
  const p = databasePath(variable, env);
  return { path: p, ...openReadOnly(p) };
}

/** Bytes 18-19 of the SQLite header are 2 for a database in WAL mode. */
function walHeader(file: string): boolean {
  try {
    const fd = fs.openSync(file, 'r');
    try {
      const b = Buffer.alloc(2);
      fs.readSync(fd, b, 0, 2, 18);
      return b[0] === 2 && b[1] === 2;
    } finally { fs.closeSync(fd); }
  } catch { return false; }
}

export function hasTable(db: Db | null, name: string): boolean {
  if (!db) return false;
  try { return !!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name); } catch { return false; }
}

export function columns(db: Db, table: string): Set<string> {
  try { return new Set((db.prepare(`PRAGMA table_info("${table.replace(/"/g, '""')}")`).all() as Array<{ name: string }>).map(r => r.name)); } catch { return new Set(); }
}

export const count = (db: Db, sql: string, ...p: Array<string | number>): number => Number((db.prepare(sql).get(...p) as { n?: number } | undefined)?.n ?? 0);

/** Runs `fn` on the read-only database of `variable`; the connection is always closed. */
export function withDb<T>(variable: string, env: NodeJS.ProcessEnv, fn: (db: Db, p: string) => T): { value: T | null; path: string; note: string | null } {
  const o = openNamed(variable, env);
  if (!o.db) return { value: null, path: o.path, note: o.note };
  try { return { value: fn(o.db, o.path), path: o.path, note: null }; } finally { o.db.close(); }
}

// ------------------------------------------------------------------ facts per file

export interface DbFacts {
  name: string;
  variable: string;
  path: string;
  exists: boolean;
  note: string | null;
  files: { db: number | null; wal: number | null; shm: number | null };
  journal_mode: string | null;
  user_version: number | null;
  tables: Record<string, number>;
  /** `ok`, the first problem quick_check reported, or null when not run. */
  quick_check: string | null;
}

const size = (f: string): number | null => { try { return fs.statSync(f).size; } catch { return null; } };

export function dbFacts(variable: string, env: NodeJS.ProcessEnv, opts: { quickCheck?: boolean; rowCounts?: boolean } = {}): DbFacts {
  const spec = DATABASE_FILES.find(d => d.variable === variable)!;
  const o = openNamed(variable, env);
  const facts: DbFacts = {
    name: spec.name, variable, path: o.path, exists: !isMemoryPath(o.path) && fs.existsSync(o.path), note: o.note,
    files: { db: size(o.path), wal: size(`${o.path}-wal`), shm: size(`${o.path}-shm`) },
    journal_mode: null, user_version: null, tables: {}, quick_check: null,
  };
  if (!o.db) return facts;
  const db = o.db;
  try {
    facts.journal_mode = String((db.prepare('PRAGMA journal_mode').get() as { journal_mode?: string } | undefined)?.journal_mode ?? '') || null;
    // An immutable open (no process holds the file) reports 'delete'; the file header says whether it is a WAL database
    if (facts.journal_mode === 'delete' && walHeader(o.path)) facts.journal_mode = 'wal';
    facts.user_version = Number((db.prepare('PRAGMA user_version').get() as { user_version?: number } | undefined)?.user_version ?? 0);
    const names = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all() as Array<{ name: string }>).map(r => r.name);
    for (const n of names) facts.tables[n] = opts.rowCounts === false ? -1 : count(db, `SELECT COUNT(*) AS n FROM "${n.replace(/"/g, '""')}"`);
    if (opts.quickCheck) {
      const r = db.prepare('PRAGMA quick_check(1)').get() as Row | undefined;
      facts.quick_check = String(r ? Object.values(r)[0] : 'no answer');
    }
  } catch (e) {
    facts.note = `read failed (${(e as { code?: string }).code ?? (e instanceof Error ? e.message : 'error')})`;
  } finally {
    db.close();
  }
  return facts;
}

export interface DiskFacts { path: string; free: number; total: number; free_pct: number }

export function diskFacts(dir: string): DiskFacts | null {
  try {
    const st = fs.statfsSync(dir);
    const free = Number(st.bavail) * Number(st.bsize);
    const total = Number(st.blocks) * Number(st.bsize);
    return { path: dir, free, total, free_pct: total ? Math.round((free / total) * 1000) / 10 : 100 };
  } catch { return null; }
}

export interface QuotaFacts {
  quota_bytes: number;
  retention_days: number;
  used_bytes: number | null;
  percent: number | null;
  files_held: number | null;
  oldest_content_at: string | null;
}

/** Retrieved file content held in queue.db against STORAGE_QUOTA_BYTES (the same rule as the queue's own stats). */
export function quotaFacts(env: NodeJS.ProcessEnv): QuotaFacts {
  const policy = readStoragePolicy(env);
  const r = withDb('QUEUE_DB_PATH', env, db => {
    if (!hasTable(db, 'jobs')) return null;
    const evicted = columns(db, 'jobs').has('content_evicted_at') ? 'AND content_evicted_at IS NULL' : '';
    return db.prepare(`SELECT SUM(COALESCE(content_size, length(content), 0)) AS used, COUNT(*) AS n, MIN(completed_at) AS oldest
      FROM jobs WHERE status = 'completed' AND content IS NOT NULL ${evicted}`).get() as { used: number | null; n: number; oldest: string | null };
  }).value;
  const used = r ? Number(r.used ?? 0) : null;
  return {
    quota_bytes: policy.quotaBytes, retention_days: policy.retentionDays, used_bytes: used,
    percent: used === null ? null : policy.quotaBytes > 0 ? Math.round((used / policy.quotaBytes) * 1000) / 10 : (used > 0 ? 100 : 0),
    files_held: r ? Number(r.n) : null, oldest_content_at: r?.oldest ?? null,
  };
}

/** The absolute data directory (DATA_DIR, else the working directory). */
export function absDataDir(env: NodeJS.ProcessEnv): string {
  return path.resolve(dataDir(env));
}
