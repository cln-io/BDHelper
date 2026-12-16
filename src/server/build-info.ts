import fs from 'fs';
import path from 'path';
import { RELEASE_VERSION_RE } from './version.js';

/**
 * Build provenance baked into the image by the Dockerfile (ARG → ENV) from the
 * GitHub workflow: release version, git SHA, build date, image tag. Printed at
 * startup and exposed by /health, the navbar badge, the dashboard Status page,
 * the verification report and the API spec, so a running container can always
 * be matched to a commit.
 */
export interface BuildInfo {
  /**
   * Release version `<major>.<minor>.<commit count>` (BDHELPER_VERSION, computed by the workflow, see
   * version.ts); without it package.json's version, with `-dev` appended when no git sha is baked either
   * (local / harness runs), so such a run is never mistaken for a released build.
   */
  version: string;
  gitSha: string | null;  // full commit sha
  gitShort: string | null;
  buildDate: string | null;
  imageTag: string | null;
  nodeVersion: string;
}

let cached: BuildInfo | null = null;

function packageJsonVersion(): string {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8')) as { version?: unknown };
    if (typeof pkg.version === 'string') return pkg.version;
  } catch { /* no package.json next to the process */ }
  return 'unknown';
}

/** BDHELPER_VERSION when well-formed, else package.json's version (+ `-dev` without a baked git sha). */
export function resolveVersion(env: NodeJS.ProcessEnv, sha: string | null, pkgVersion: () => string = packageJsonVersion): string {
  const baked = env.BDHELPER_VERSION?.trim();
  if (baked && RELEASE_VERSION_RE.test(baked)) return baked;
  const v = pkgVersion();
  return sha ? v : `${v}-dev`;
}

export function buildInfo(env: NodeJS.ProcessEnv = process.env): BuildInfo {
  if (cached && env === process.env) return cached;
  const sha = env.BDHELPER_GIT_SHA?.trim() || null;
  const info: BuildInfo = {
    version: resolveVersion(env, sha),
    gitSha: sha,
    gitShort: sha ? sha.slice(0, 7) : null,
    buildDate: env.BDHELPER_BUILD_DATE?.trim() || null,
    imageTag: env.BDHELPER_IMAGE_TAG?.trim() || null,
    nodeVersion: process.version
  };
  if (env === process.env) cached = info;
  return info;
}

/** One line for logs: "bdhelper 1.1.412 (git 14b7973, built 2026-11-05T19:40:00Z, image main) on Node v26.13.0" */
export function buildInfoLine(info: BuildInfo = buildInfo()): string {
  const parts = [info.gitShort ? `git ${info.gitShort}` : 'git unknown (local build)'];
  if (info.buildDate) parts.push(`built ${info.buildDate}`);
  if (info.imageTag) parts.push(`image ${info.imageTag}`);
  return `bdhelper ${info.version} (${parts.join(', ')}) on Node ${info.nodeVersion}`;
}
