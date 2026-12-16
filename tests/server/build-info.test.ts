import { buildInfo, buildInfoLine, resolveVersion } from '../../src/server/build-info';
import { specVersion } from '../../src/server/swagger-config';

jest.unmock('../../src/server/swagger-config.js');

describe('buildInfo', () => {
  it('reads the baked-in provenance and formats one log line', () => {
    const info = buildInfo({ BDHELPER_VERSION: '1.0.412', BDHELPER_GIT_SHA: '14b79731234567890', BDHELPER_BUILD_DATE: '2026-11-05T19:40:00Z', BDHELPER_IMAGE_TAG: 'main' });
    expect(info.gitShort).toBe('14b7973');
    expect(info.version).toBe('1.0.412');
    expect(buildInfoLine(info)).toMatch(/^bdhelper 1\.0\.412 \(git 14b7973, built 2026-11-05T19:40:00Z, image main\) on Node v/);
    expect(specVersion(info)).toBe('1.0.412+14b7973');
  });
  it('marks local builds: package.json version with -dev', () => {
    const info = buildInfo({});
    expect(info.gitSha).toBeNull();
    expect(info.version).toMatch(/^\d+\.\d+\.\d+-dev$/);
    expect(buildInfoLine(info)).toContain('git unknown (local build)');
    expect(specVersion(info)).toBe(info.version);
  });
});

describe('resolveVersion', () => {
  const pkg = () => '1.0.0';
  it('prefers a well-formed BDHELPER_VERSION', () => {
    expect(resolveVersion({ BDHELPER_VERSION: ' 1.0.412 ' }, 'abc', pkg)).toBe('1.0.412');
    expect(resolveVersion({ BDHELPER_VERSION: '2.1.7' }, null, pkg)).toBe('2.1.7');
  });
  it('ignores a malformed BDHELPER_VERSION', () => {
    for (const v of ['', 'v1.0.412', '1.0', '1.0.412-rc', '1.0.x', 'latest']) {
      expect(resolveVersion({ BDHELPER_VERSION: v }, 'abc', pkg)).toBe('1.0.0');
      expect(resolveVersion({ BDHELPER_VERSION: v }, null, pkg)).toBe('1.0.0-dev');
    }
  });
  it('falls back to package.json: plain with a baked sha (older images), -dev without', () => {
    expect(resolveVersion({}, 'abc', pkg)).toBe('1.0.0');
    expect(resolveVersion({}, null, pkg)).toBe('1.0.0-dev');
  });
});
