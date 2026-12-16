/**
 * Prints the release version of this checkout: `<major>.<minor>.<commit count>`.
 *
 *   npm run -s version:print      (= npx tsx scripts/version.ts)
 *
 * The GitHub workflow runs this on the built commit and passes the result as the `VERSION` build arg, so a
 * local checkout prints the same number the image of that commit carries. Exits 1 (and prints nothing on
 * stdout) on a shallow clone, without git, or with a malformed package.json version. The logic lives in
 * src/server/version.ts (unit-tested).
 */
import { computeVersion } from '../src/server/version.js';

try {
  process.stdout.write(computeVersion(process.cwd()) + '\n');
} catch (e) {
  process.stderr.write(`version: ${(e as Error).message}\n`);
  process.exit(1);
}
