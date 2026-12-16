/**
 * Persistent error log wiring: open the store (ERROR_LOG_DB_PATH), attach it to the process-wide
 * recorder, and feed the console hook into it. See store.ts (storage, bounds), recorder.ts (what is
 * recorded, redaction, batching) and routes.ts (the admin API under /dashboard/api/errors).
 */
import { addConsoleSink } from '../diagnose/log-ring.js';
import type { Redactor } from '../diagnostics/redact.js';
import { readErrorLogConfig, type ErrorLogConfig } from './config.js';
import { errorLog, recordConsole, type ErrorRecorder } from './recorder.js';
import { ErrorLogStore } from './store.js';

export { errorLog } from './recorder.js';
export { ErrorLogStore } from './store.js';

const SINKED = new WeakSet<ErrorRecorder>();

/** The console hook (installConsoleRing) feeds every console.warn / console.error line into the recorder (once per recorder). */
export function installConsoleSink(recorder: ErrorRecorder = errorLog): boolean {
  if (SINKED.has(recorder)) return false;
  SINKED.add(recorder);
  addConsoleSink((level, args) => recordConsole(level, args, recorder));
  return true;
}

export interface ErrorLogHandle {
  store: ErrorLogStore;
  recorder: ErrorRecorder;
  config: ErrorLogConfig;
  /** Flush pending events, detach and close the store. */
  stop: () => Promise<void>;
}

export function openErrorLog(opts: { env?: NodeJS.ProcessEnv; recorder?: ErrorRecorder; redactor?: () => Redactor; dbPath?: string } = {}): ErrorLogHandle {
  const config = readErrorLogConfig(opts.env);
  const recorder = opts.recorder ?? errorLog;
  const store = new ErrorLogStore(opts.dbPath ?? config.dbPath, config);
  if (opts.redactor) recorder.setRedactor(opts.redactor);
  for (const w of config.warnings) console.warn(`[errorlog] ${w}`);
  store.ready.then(() => { if (!store.isClosed) recorder.attach(store); }, e => {
    recorder.quiet(() => console.error(`⚠️ [errorlog] database initialisation failed (${config.dbPath}): ${e instanceof Error ? e.message : String(e)}; errors are only printed to the console`));
  });
  installConsoleSink(recorder);
  return {
    store, recorder, config,
    stop: async () => {
      await recorder.detach(store);
      await store.close();
    },
  };
}
