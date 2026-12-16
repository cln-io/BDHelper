import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';

/**
 * The release version: `<major>.<minor>.<commit count>`.
 *
 * `<major>.<minor>` come from package.json's version (raised by hand: 1.0 → 1.1 or 2.0); the patch number is
 * `git rev-list --count HEAD` of the built commit, so every commit on main is one higher. Computed at build
 * time (the GitHub workflow runs `npm run version:print` and passes the result as the `VERSION` build arg,
 * baked into the image as `BDHELPER_VERSION`); nothing is committed back to the repository.
 *
 * A shallow clone only knows part of the history and would give a wrong (too small) count: the computation
 * refuses one instead of printing a wrong number.
 */

/** A released build's version: three dot-separated numbers. */
export const RELEASE_VERSION_RE = /^\d+\.\d+\.\d+$/;

export class VersionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VersionError';
  }
}

/** `<major>.<minor>` of a package.json version ("1.0.0", "2.3.0-rc.1" → "2.3"); throws on anything else. */
export function majorMinor(pkgVersion: unknown): string {
  if (typeof pkgVersion !== 'string') throw new VersionError('package.json has no version string');
  const m = /^(\d+)\.(\d+)(?:\.\d+)?(?:[-+][0-9A-Za-z.+-]*)?$/.exec(pkgVersion.trim());
  if (!m) throw new VersionError(`package.json version "${pkgVersion}" is not <major>.<minor>.<patch>`);
  return `${Number(m[1])}.${Number(m[2])}`;
}

/** `<major>.<minor>.<count>` from package.json's version and the commit count. */
export function releaseVersion(pkgVersion: unknown, commitCount: number): string {
  if (!Number.isInteger(commitCount) || commitCount < 1) throw new VersionError(`commit count ${commitCount} is not a positive integer`);
  return `${majorMinor(pkgVersion)}.${commitCount}`;
}

/** Runs git with the given arguments in a directory and returns trimmed stdout (throws when git fails). */
export type GitRunner = (args: string[], cwd: string) => string;

export const runGit: GitRunner = (args, cwd) =>
  execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();

/**
 * The version of the checkout in `cwd`: reads its package.json and counts the commits reachable from HEAD.
 * Throws a VersionError on a shallow repository, a missing git, or a malformed package.json version.
 */
export function computeVersion(cwd: string = process.cwd(), git: GitRunner = runGit,
  readPkg: (dir: string) => string = dir => fs.readFileSync(path.join(dir, 'package.json'), 'utf8')): string {
  let pkg: { version?: unknown };
  try {
    pkg = JSON.parse(readPkg(cwd)) as { version?: unknown };
  } catch (e) {
    throw new VersionError(`cannot read package.json: ${(e as Error).message}`);
  }
  const mm = majorMinor(pkg.version);
  let shallow: string;
  let count: string;
  try {
    shallow = git(['rev-parse', '--is-shallow-repository'], cwd);
    count = git(['rev-list', '--count', 'HEAD'], cwd);
  } catch (e) {
    throw new VersionError(`git failed: ${(e as Error).message.split('\n')[0]}`);
  }
  if (shallow !== 'false') {
    throw new VersionError('shallow repository: the commit count would be wrong. Fetch the full history ' +
      '(git fetch --unshallow, or actions/checkout with fetch-depth: 0)');
  }
  if (!/^\d+$/.test(count)) throw new VersionError(`unexpected commit count "${count}"`);
  return `${mm}.${Number(count)}`;
}
