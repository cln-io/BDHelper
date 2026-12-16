/**
 * Consecutive rejected console logins, counted ACROSS restarts.
 *
 * The in-process login breaker (EDRClient.loginBlock) stops retries inside one process, but every restart (crash
 * loop, redeploy, swarm reschedule) sends one more login and the account locks after a few. This keeps a small JSON
 * next to the queue database (QUEUE_DB_PATH's directory, the persistent data volume):
 *
 *   { "count": 2, "firstAt": "...", "lastAt": "...", "at": ["...", "..."] }
 *
 * A successful login deletes it. After LOGIN_MAX_CONSECUTIVE_REJECTS (default 3; 0 = off) the BOOT login is skipped;
 * the manual "Retry login & start jobs" on /setup/ always sends one. With QUEUE_DB_PATH=:memory: or an unwritable
 * directory the counter silently lives in memory only (this process).
 */
import fs from 'fs';
import path from 'path';
import { databasePath } from './data-dir.js';

export const LOGIN_REJECTS_FILE = 'login-rejects.json';

export interface LoginRejectState {
  count: number;
  firstAt: string | null;
  lastAt: string | null;
  /** Timestamps of the recorded rejections (last 20). */
  at: string[];
}

const EMPTY: LoginRejectState = { count: 0, firstAt: null, lastAt: null, at: [] };

/** LOGIN_MAX_CONSECUTIVE_REJECTS: default 3, 0 = guard off, invalid → 3. */
export function maxConsecutiveRejects(env: NodeJS.ProcessEnv = process.env): number {
  const raw = (env.LOGIN_MAX_CONSECUTIVE_REJECTS ?? '').trim();
  if (raw === '') return 3;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 3;
}

export class LoginRejectCounter {
  /** null = not persisted (in-memory database); the count then covers this process only. */
  readonly filePath: string | null;
  private memory: LoginRejectState = { ...EMPTY, at: [] };
  /** False after a failed write: the state is kept in memory from then on. */
  private writable = true;
  private lastReadProblem: string | null = null;

  constructor(filePath: string | null) {
    this.filePath = filePath;
  }

  /** The file next to QUEUE_DB_PATH (default DATA_DIR/queue.db); none for an in-memory queue database. */
  static fromEnv(env: NodeJS.ProcessEnv = process.env): LoginRejectCounter {
    const db = databasePath('QUEUE_DB_PATH', env);
    if (db === ':memory:' || db.startsWith('file::memory:') || db === '') return new LoginRejectCounter(null);
    return new LoginRejectCounter(path.join(path.dirname(db), LOGIN_REJECTS_FILE));
  }

  get persisted(): boolean {
    return this.filePath !== null && this.writable;
  }

  read(): LoginRejectState {
    if (!this.persisted) return { ...this.memory, at: [...this.memory.at] };
    try {
      const j = JSON.parse(fs.readFileSync(this.filePath!, 'utf8')) as Partial<LoginRejectState>;
      const count = typeof j.count === 'number' && Number.isFinite(j.count) && j.count > 0 ? Math.floor(j.count) : 0;
      return {
        count,
        firstAt: typeof j.firstAt === 'string' ? j.firstAt : null,
        lastAt: typeof j.lastAt === 'string' ? j.lastAt : null,
        at: Array.isArray(j.at) ? j.at.filter((x): x is string => typeof x === 'string').slice(-20) : []
      };
    } catch (e) {
      // Missing file = no rejection on record (an operator may delete it to override); unreadable = in-memory state
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') return { ...EMPTY, at: [] };
      // read() runs on every status poll: one line per distinct problem
      const why = e instanceof Error ? e.message : String(e);
      if (why !== this.lastReadProblem) console.warn(`⚠️ [AUTH] Rejected-login counter ${this.filePath} unreadable, using the in-memory count (${this.memory.count}): ${why}`);
      this.lastReadProblem = why;
      return { ...this.memory, at: [...this.memory.at] };
    }
  }

  recordRejection(now: Date = new Date()): LoginRejectState {
    const prev = this.read();
    const iso = now.toISOString();
    const next: LoginRejectState = { count: prev.count + 1, firstAt: prev.firstAt ?? iso, lastAt: iso, at: [...prev.at, iso].slice(-20) };
    this.memory = next;
    if (this.persisted) {
      try {
        fs.writeFileSync(this.filePath!, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
      } catch (e) {
        console.warn(`⚠️ [AUTH] Rejected-login counter ${this.filePath} not writable, counting in memory only (lost on restart): ${e instanceof Error ? e.message : String(e)}`);
        this.writable = false; // unwritable data dir: count in memory only
      }
    }
    return next;
  }

  reset(): void {
    this.memory = { ...EMPTY, at: [] };
    if (this.filePath) {
      try {
        fs.unlinkSync(this.filePath);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== 'ENOENT') console.warn(`⚠️ [AUTH] Rejected-login counter ${this.filePath} could not be reset (the old count stays on disk): ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  }
}

/** Should the BOOT login be skipped? (count reached the limit; 0 = never skip) */
export function bootLoginSkipped(state: LoginRejectState, max: number): boolean {
  return max > 0 && state.count >= max;
}
