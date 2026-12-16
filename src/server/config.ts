/**
 * Small, dependency-free config readers shared by the server, orchestrator wiring and dashboard.
 */

/** Conventional password for malware sample archives (what analysts' tooling expects). */
export const DEFAULT_ARCHIVE_PASSWORD = 'infected';

/**
 * DOWNLOAD_ARCHIVE_PASSWORD: password the console is asked to put on download archives
 * (remote-access file downloads and the default for quarantine retrieval).
 * Unset → `infected`; set to an empty string → no password.
 */
export function readDownloadArchivePassword(env: NodeJS.ProcessEnv = process.env): string {
  const v = env.DOWNLOAD_ARCHIVE_PASSWORD;
  return v === undefined ? DEFAULT_ARCHIVE_PASSWORD : v;
}
