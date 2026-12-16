/**
 * Release version <major>.<minor>.<commit count> (src/server/version.ts, printed by scripts/version.ts and
 * used by the GitHub workflow as the VERSION build arg).
 */
import { RELEASE_VERSION_RE, VersionError, computeVersion, majorMinor, releaseVersion, type GitRunner } from '../../src/server/version.js';

function fakeGit(o: { shallow?: string; count?: string; fail?: boolean } = {}): GitRunner & { calls: string[][] } {
  const calls: string[][] = [];
  const fn = ((args: string[]) => {
    calls.push(args);
    if (o.fail) throw new Error('spawn git ENOENT\nmore');
    if (args[0] === 'rev-parse' && args[1] === '--is-shallow-repository') return o.shallow ?? 'false';
    if (args[0] === 'rev-list' && args[1] === '--count' && args[2] === 'HEAD') return o.count ?? '412';
    throw new Error(`unexpected git ${args.join(' ')}`);
  }) as GitRunner & { calls: string[][] };
  fn.calls = calls;
  return fn;
}
const pkg = (version: unknown) => () => JSON.stringify({ name: 'x', version });

describe('releaseVersion / majorMinor', () => {
  it('forms <major>.<minor>.<count> from package.json major.minor', () => {
    expect(releaseVersion('1.0.0', 412)).toBe('1.0.412');
    expect(releaseVersion('2.3.9', 1)).toBe('2.3.1');
    expect(releaseVersion('1.1.0-rc.1', 500)).toBe('1.1.500');
    expect(releaseVersion('01.02.0', 7)).toBe('1.2.7');
    expect(RELEASE_VERSION_RE.test(releaseVersion('1.0.0', 412))).toBe(true);
  });
  it('rejects malformed package versions and counts', () => {
    for (const v of [undefined, 1, '', 'latest', 'v1.0.0', '1', '1.x.0', '1.0.0 extra']) expect(() => majorMinor(v)).toThrow(VersionError);
    for (const n of [0, -1, 1.5, NaN]) expect(() => releaseVersion('1.0.0', n)).toThrow(VersionError);
  });
});

describe('computeVersion', () => {
  it('counts the commits of HEAD in a full clone', () => {
    const git = fakeGit({ count: '412' });
    expect(computeVersion('/repo', git, pkg('1.0.0'))).toBe('1.0.412');
    expect(git.calls).toEqual([['rev-parse', '--is-shallow-repository'], ['rev-list', '--count', 'HEAD']]);
  });
  it('follows a hand-raised major/minor', () => {
    expect(computeVersion('/repo', fakeGit({ count: '413' }), pkg('1.1.0'))).toBe('1.1.413');
  });
  it('refuses a shallow repository instead of printing a wrong count', () => {
    expect(() => computeVersion('/repo', fakeGit({ shallow: 'true', count: '1' }), pkg('1.0.0'))).toThrow(/shallow repository/);
    // an old git without --is-shallow-repository echoes the flag back: also refused
    expect(() => computeVersion('/repo', fakeGit({ shallow: '--is-shallow-repository' }), pkg('1.0.0'))).toThrow(VersionError);
  });
  it('refuses a malformed package.json version or an unreadable package.json', () => {
    expect(() => computeVersion('/repo', fakeGit(), pkg('latest'))).toThrow(/not <major>.<minor>.<patch>/);
    expect(() => computeVersion('/repo', fakeGit(), pkg(undefined))).toThrow(/no version string/);
    expect(() => computeVersion('/repo', fakeGit(), () => '{ not json')).toThrow(/cannot read package.json/);
  });
  it('fails without git or with odd output', () => {
    expect(() => computeVersion('/repo', fakeGit({ fail: true }), pkg('1.0.0'))).toThrow(/git failed: spawn git ENOENT$/);
    expect(() => computeVersion('/repo', fakeGit({ count: 'abc' }), pkg('1.0.0'))).toThrow(/unexpected commit count/);
  });
});
