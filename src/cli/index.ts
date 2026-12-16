#!/usr/bin/env node
/**
 * The operator CLI entry: `node dist/cli/index.js <command>` (in the container: `docker exec <ctr> node
 * dist/cli/index.js doctor`), `npm run cli -- <command>`, or the `bdhelper` bin. Commands: src/cli/commands.ts,
 * docs/cli.md. Nothing here starts the HTTP server, a scheduler, a background lane or a console login.
 */
import { runCli } from './commands.js';

const ESC = String.fromCharCode(27);

/** A token typed or pasted on a terminal: read without echo (raw mode), up to Enter or Ctrl-D; Ctrl-C aborts. */
function readHidden(): Promise<string> {
  const stdin = process.stdin;
  process.stderr.write('paste the token, then Enter (input is not shown): ');
  return new Promise((resolve, reject) => {
    let buf = '';
    const done = (err?: Error): void => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener('data', onData);
      process.stderr.write('\n');
      if (err) reject(err); else resolve(buf.split(`${ESC}[200~`).join('').split(`${ESC}[201~`).join(''));
    };
    const onData = (chunk: Buffer): void => {
      for (const ch of chunk.toString('utf8')) {
        if (ch === '\u0003') return done(new Error('aborted'));
        if (ch === '\r' || ch === '\n' || ch === '\u0004') return done();
        if (ch === '\u007f' || ch === '\b') buf = buf.slice(0, -1);
        else buf += ch;
      }
    };
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on('data', onData);
  });
}

async function readStdin(): Promise<string> {
  if (process.stdin.isTTY) return readHidden();
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

const ac = new AbortController();
process.on('SIGINT', () => ac.abort());
process.on('SIGTERM', () => ac.abort());

const code = await runCli(process.argv.slice(2), {
  env: process.env,
  out: t => { process.stdout.write(t); },
  err: t => { process.stderr.write(t); },
  readStdin,
  color: !!process.stdout.isTTY && !(process.env.NO_COLOR ?? ''),
  signal: ac.signal,
});
process.exitCode = code;
