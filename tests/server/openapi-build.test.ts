/**
 * Build-time spec generation (npm run build → dist/openapi.json) and the server's choice between
 * the generated file and runtime generation.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { provenanceEnv, writeOpenApiSpec } from '../../src/server/openapi-build.js';
import { loadSwaggerSpec, type OpenApiDocument } from '../../src/server/swagger-config.js';

jest.unmock('swagger-jsdoc');
jest.unmock('../../src/server/swagger-config.js');

const KEY_OPERATIONS = [
  'GET /health', 'GET /api/health', 'GET /api/devices', 'GET /api/devices/{id}', 'POST /api/devices/{id}/exec',
  'POST /api/devices/{id}/upload', 'GET /api/incidents', 'POST /api/queue/files', 'POST /api/queue/uploads',
  'GET /api/queue/remote-shell', 'GET /api/inventory/hosts/{id}/presence', 'GET /api/quarantine',
  'GET /dashboard/api/status', 'GET /dashboard/api/health', 'GET /dashboard/api/network',
  'POST /dashboard/api/requests', 'GET /dashboard/api/requests/{id}/download', 'POST /dashboard/api/mail/test',
  'GET /api/diagnose/connectivity'
];
const REMOVED_PATHS = ['/setup/api/network', '/api/risks/summary', '/api/actions', '/api/websocket/health'];

function operations(spec: OpenApiDocument): string[] {
  return Object.entries(spec.paths).flatMap(([p, o]) => Object.keys(o).map(m => `${m.toUpperCase()} ${p}`));
}

describe('openapi build', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openapi-'));
  const out = path.join(dir, 'openapi.json');
  let spec: OpenApiDocument;
  const quiet = jest.spyOn(console, 'warn').mockImplementation(() => undefined);

  beforeAll(() => {
    spec = writeOpenApiSpec(out, provenanceEnv({ GIT_SHA: '0123456789abcdef', BUILD_DATE: '2026-11-16T00:00:00Z', IMAGE_TAG: 'main-0123456' }, () => undefined, () => undefined));
  });
  afterAll(() => {
    quiet.mockRestore();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('writes valid JSON identical to the returned spec', () => {
    expect(JSON.parse(fs.readFileSync(out, 'utf8'))).toEqual(JSON.parse(JSON.stringify(spec)));
    expect(spec.openapi).toBe('3.0.0');
  });

  it('stamps the package version and the build provenance', () => {
    const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8')) as { version: string };
    expect(spec.info.version).toBe(`${pkg.version}+0123456`);
    expect(spec['x-build']).toEqual(expect.objectContaining({
      version: pkg.version, gitSha: '0123456789abcdef', buildDate: '2026-11-16T00:00:00Z', imageTag: 'main-0123456', generatedBy: 'build'
    }));
  });

  it('stamps the release version from the VERSION build arg into info.version and x-build', () => {
    const env = provenanceEnv({ VERSION: '1.0.412', GIT_SHA: 'f0ebd60aaaaaaaaa' }, () => undefined, () => '9.9.9');
    expect(env.BDHELPER_VERSION).toBe('1.0.412');
    const o = path.join(dir, 'versioned.json');
    const s = writeOpenApiSpec(o, env);
    expect(s.info.version).toBe('1.0.412+f0ebd60');
    expect(s['x-build']).toEqual(expect.objectContaining({ version: '1.0.412', gitSha: 'f0ebd60aaaaaaaaa' }));
  });

  it('computes the version from the checkout when no build arg is given', () => {
    expect(provenanceEnv({}, () => 'abc', () => '1.2.300').BDHELPER_VERSION).toBe('1.2.300');
    expect(provenanceEnv({ BDHELPER_VERSION: '2.0.5', VERSION: '1.0.1' }, () => 'abc', () => '1.2.300').BDHELPER_VERSION).toBe('2.0.5');
  });

  it('documents the key routes and none of the removed ones', () => {
    expect(operations(spec)).toEqual(expect.arrayContaining(KEY_OPERATIONS));
    for (const p of REMOVED_PATHS) expect(spec.paths[p]).toBeUndefined();
    expect(JSON.stringify(spec)).not.toContain('/setup/api/network');
  });

  it('does not advertise the setup page or its API (paths, tag, descriptions)', () => {
    expect(Object.keys(spec.paths).filter(p => p.startsWith('/setup'))).toEqual([]);
    expect(((spec.tags ?? []) as Array<{ name: string }>).map(t => t.name)).not.toContain('Setup');
    expect(JSON.stringify(spec)).not.toMatch(/\/setup\/|setup page/i);
  });

  it('gives every operation a summary, a tag and responses, and every $ref resolves', () => {
    const declaredTags = new Set(((spec.tags ?? []) as Array<{ name: string }>).map(t => t.name));
    for (const [p, methods] of Object.entries(spec.paths)) {
      for (const [m, op] of Object.entries(methods as Record<string, { summary?: string; tags?: string[]; responses?: object }>)) {
        const where = `${m.toUpperCase()} ${p}`;
        expect([where, typeof op.summary]).toEqual([where, 'string']);
        expect([where, op.tags?.length ?? 0]).not.toEqual([where, 0]);
        for (const t of op.tags ?? []) expect([where, t, declaredTags.has(t)]).toEqual([where, t, true]);
        expect([where, Object.keys(op.responses ?? {}).length > 0]).toEqual([where, true]);
      }
    }
    const schemas = ((spec.components as { schemas?: Record<string, unknown> } | undefined)?.schemas) ?? {};
    const refs = [...JSON.stringify(spec).matchAll(/"\$ref":"#\/components\/schemas\/([^"]+)"/g)].map(r => r[1]);
    expect(refs.filter(r => !(r in schemas))).toEqual([]);
  });

  it('provenance: BDHELPER_* wins over the Docker build args, git HEAD is the last resort', () => {
    expect(provenanceEnv({ BDHELPER_GIT_SHA: 'aaa', GIT_SHA: 'bbb' }, () => 'ccc').BDHELPER_GIT_SHA).toBe('aaa');
    expect(provenanceEnv({ GIT_SHA: ' bbb ' }, () => 'ccc').BDHELPER_GIT_SHA).toBe('bbb');
    expect(provenanceEnv({ GIT_SHA: '' }, () => 'ccc').BDHELPER_GIT_SHA).toBe('ccc');
    expect(provenanceEnv({}, () => undefined, () => undefined)).toEqual({ BDHELPER_VERSION: undefined, BDHELPER_GIT_SHA: undefined, BDHELPER_BUILD_DATE: undefined, BDHELPER_IMAGE_TAG: undefined });
  });

  it('the server serves the generated file when told to use it', () => {
    const served = loadSwaggerSpec({ file: out, useFile: true });
    expect((served['x-build'] as { generatedBy: string }).generatedBy).toBe('build');
    expect(served.info.version).toBe(spec.info.version);
  });

  it('falls back to runtime generation without the file or when running from sources', () => {
    const missing = loadSwaggerSpec({ file: path.join(dir, 'nope.json'), useFile: true });
    expect((missing['x-build'] as { generatedBy: string }).generatedBy).toBe('runtime');
    expect(operations(missing)).toEqual(expect.arrayContaining(KEY_OPERATIONS));
    const fromSources = loadSwaggerSpec({ file: out, useFile: false });
    expect((fromSources['x-build'] as { generatedBy: string }).generatedBy).toBe('runtime');
  });

  it('falls back to runtime generation when the file is not JSON', () => {
    const bad = path.join(dir, 'bad.json');
    fs.writeFileSync(bad, '{ not json');
    expect((loadSwaggerSpec({ file: bad, useFile: true })['x-build'] as { generatedBy: string }).generatedBy).toBe('runtime');
  });
});
