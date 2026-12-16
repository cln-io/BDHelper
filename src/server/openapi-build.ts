/**
 * Build step (npm run build, after tsc): writes dist/openapi.json from the @swagger JSDoc blocks in src/.
 *
 *   node dist/server/openapi-build.js [outFile]
 *
 * Stamps the spec with the release version and, when known, the git sha, build date and image tag:
 * BDHELPER_VERSION / VERSION (the Docker build arg) / computed from the checkout (version.ts; none in a shallow
 * clone or without .git, then package.json's version), BDHELPER_GIT_SHA / GIT_SHA / `git rev-parse HEAD`,
 * BDHELPER_BUILD_DATE / BUILD_DATE, BDHELPER_IMAGE_TAG / IMAGE_TAG. Fails the build on YAML errors in a doc block.
 */
import fs from 'fs';
import path from 'path';
import { execFileSync } from 'child_process';
import { buildInfo } from './build-info.js';
import { computeVersion } from './version.js';
import { generateSwaggerSpec, generatedSpecPath, swaggerApis, type OpenApiDocument } from './swagger-config.js';

function gitHead(): string | undefined {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim() || undefined;
  } catch {
    return undefined; // no git binary or no .git (Docker build context): the build args carry the sha
  }
}

function gitVersion(): string | undefined {
  try {
    return computeVersion(process.cwd());
  } catch {
    return undefined; // shallow clone, no git or no .git: the VERSION build arg carries it
  }
}

/** The build environment mapped onto the BDHELPER_* names buildInfo() reads. */
export function provenanceEnv(env: NodeJS.ProcessEnv = process.env, head: () => string | undefined = gitHead,
  version: () => string | undefined = gitVersion): NodeJS.ProcessEnv {
  const pick = (...v: Array<string | undefined>): string | undefined => v.map(x => x?.trim()).find(x => !!x);
  return {
    BDHELPER_VERSION: pick(env.BDHELPER_VERSION, env.VERSION) ?? version(),
    BDHELPER_GIT_SHA: pick(env.BDHELPER_GIT_SHA, env.GIT_SHA) ?? head(),
    BDHELPER_BUILD_DATE: pick(env.BDHELPER_BUILD_DATE, env.BUILD_DATE),
    BDHELPER_IMAGE_TAG: pick(env.BDHELPER_IMAGE_TAG, env.IMAGE_TAG)
  };
}

export function writeOpenApiSpec(outFile: string = generatedSpecPath(), env: NodeJS.ProcessEnv = provenanceEnv()): OpenApiDocument {
  const root = fs.existsSync('./src/server/app.ts') ? 'src' : 'dist';
  const spec = generateSwaggerSpec({ build: buildInfo(env), generatedAt: new Date().toISOString(), generatedBy: 'build' }, swaggerApis(root));
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  fs.writeFileSync(outFile, JSON.stringify(spec, null, 2) + '\n');
  return spec;
}

if (process.argv[1] && path.basename(process.argv[1]) === 'openapi-build.js') {
  const out = process.argv[2] ? path.resolve(process.argv[2]) : generatedSpecPath();
  const spec = writeOpenApiSpec(out);
  const ops = Object.values(spec.paths).reduce((n, p) => n + Object.keys(p).length, 0);
  console.log(`[openapi] wrote ${path.relative(process.cwd(), out)}: ${Object.keys(spec.paths).length} paths, ${ops} operations, version ${spec.info.version}`);
}
