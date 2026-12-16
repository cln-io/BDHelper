/**
 * uncaughtException / unhandledRejection handlers of the service (installed by src/server/index.ts).
 *
 * Console output and behaviour as before: an uncaught exception prints its block and exits with 1; an
 * unhandled rejection prints its block and the service keeps running. Both are first recorded in the
 * persistent error log (source `process`, with the stack); before the exit the pending error log
 * events are flushed (at most FLUSH_BEFORE_EXIT_MS, so a stuck disk cannot hold the exit back).
 */
import { inspect } from 'util';
import { errorLog, recordProcessError, type ErrorRecorder } from '../errorlog/recorder.js';

export const FLUSH_BEFORE_EXIT_MS = 2000;

interface ProcessLike {
  on(event: 'uncaughtException', fn: (error: Error) => void): unknown;
  on(event: 'unhandledRejection', fn: (reason: unknown, promise: Promise<unknown>) => void): unknown;
}

export interface ProcessHandlerOptions {
  recorder?: ErrorRecorder;
  exit?: (code: number) => void;
  shouldLog?: (level: string) => boolean;
  flushTimeoutMs?: number;
}

export function installProcessHandlers(proc: ProcessLike = process, opts: ProcessHandlerOptions = {}): void {
  const recorder = opts.recorder ?? errorLog;
  const exit = opts.exit ?? ((code: number) => process.exit(code));
  const shouldLog = opts.shouldLog ?? (() => false);
  const flushTimeoutMs = opts.flushTimeoutMs ?? FLUSH_BEFORE_EXIT_MS;

  proc.on('uncaughtException', (error) => {
    recordProcessError('uncaughtException', error, recorder);
    recorder.quiet(() => {
      console.error('\n========= UNCAUGHT EXCEPTION =========');
      console.error('ERROR:', error?.message);
      console.error('TYPE:', error?.constructor?.name);
      if (error?.stack && shouldLog('debug')) {
        console.error('\nSTACK TRACE:');
        console.error(error.stack);
      }
      console.error('\nProcess will exit...');
      console.error('=======================================\n');
    });
    let done = false;
    const finish = (): void => {
      if (done) return;
      done = true;
      exit(1);
    };
    const timer = setTimeout(finish, flushTimeoutMs);
    timer.unref?.();
    recorder.flush().then(finish, finish);
  });

  // A stray rejected promise (seen live: an abort reason from a diagnose run whose browser tab was closed)
  // must not take the whole service down: file retrieval, the queues and the dashboard keep running.
  // It is logged loudly with the promise so the leak can be traced; uncaught exceptions still exit.
  proc.on('unhandledRejection', (reason, promise) => {
    recordProcessError('unhandledRejection', reason, recorder);
    recorder.quiet(() => {
      console.error('\n======= UNHANDLED REJECTION (logged, the service keeps running) =======');
      console.error('REASON:', reason instanceof Error ? reason.stack ?? reason.message : reason);
      console.error('PROMISE:', inspect(promise, { depth: 2 }));
      console.error('=====================================\n');
    });
  });
}
