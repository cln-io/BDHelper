/**
 * GET /setup/api/current: which configuration variables the running process has, where each
 * came from (plain env or /run/secrets/<NAME>) and its length. Values are never returned.
 */
import { selectInventorySource } from '../inventory/index.js';
import { readPublicApiConfig } from '../inventory/public-api-client.js';
import { loadedFromSecretFiles, unresolvedSecretPaths } from '../server/secret-env.js';

export const SETUP_VARIABLES = [
  'BITDEFENDER_BASE_URL',
  'BITDEFENDER_USERNAME',
  'BITDEFENDER_PASSWORD',
  'BITDEFENDER_MFA_SEED',
  'BITDEFENDER_WS_URL',
  'BITDEFENDER_TLS_INSECURE',
  'BITDEFENDER_PLAINTEXT_LOGIN',
  'BITDEFENDER_API_URL',
  'BITDEFENDER_API_KEY',
  'INVENTORY_SOURCE',
  'ALLOW_EXEC',
  'ALLOW_DIAGNOSE',
  'DIAGNOSE_TOKEN',
  'DOWNLOAD_ARCHIVE_PASSWORD',
  'DASHBOARD_REQUIRE_AUTH',
  'DASHBOARD_USER_GROUP',
  'DASHBOARD_ADMIN_GROUP',
  'DASHBOARD_DB_PATH',
  'QUARANTINE_DB_PATH',
  'DASHBOARD_SYNC_INTERVAL_MS',
  'DASHBOARD_PUBLIC_DIR',
  'DASHBOARD_THEME',
] as const;

/** The ENRICHER_* names, accepted as aliases of BITDEFENDER_API_URL / _API_KEY / _TLS_INSECURE. */
export const ENRICHER_ALIASES = ['ENRICHER_BITDEFENDER_URL', 'ENRICHER_BITDEFENDER_API_KEY', 'ENRICHER_BITDEFENDER_INSECURE_TLS'] as const;

export interface VariableState {
  name: string;
  set: boolean;
  source: 'env' | 'file' | 'unset' | 'path-missing';
  length: number;
  /** `<len=N>` (or `<unset>`), the only representation of the value that leaves the server. */
  redacted: string;
}

export function describeVariables(
  env: NodeJS.ProcessEnv = process.env,
  fromFiles: ReadonlySet<string> = loadedFromSecretFiles()
): VariableState[] {
  const names: string[] = [...SETUP_VARIABLES];
  // The ENRICHER_* aliases of the Public API settings, when the deployment uses them
  for (const k of ENRICHER_ALIASES) if (typeof env[k] === 'string' && env[k] && !names.includes(k)) names.push(k);
  // Any other DASHBOARD_* the deployment sets (names only)
  for (const k of Object.keys(env).sort()) {
    if (k.startsWith('DASHBOARD_') && !names.includes(k)) names.push(k);
  }
  return names.map(name => {
    const v = env[name];
    const set = typeof v === 'string' && v.length > 0;
    const length = typeof v === 'string' ? v.length : 0;
    return {
      name,
      set,
      source: !set ? 'unset' : fromFiles.has(name) ? 'file' : unresolvedSecretPaths().has(name) ? 'path-missing' : 'env',
      length,
      redacted: set ? `<len=${length}>` : '<unset>',
    };
  });
}

/** Public API summary for /setup/api/current: host, which variable holds the key, never the key. */
export function publicApiSummary(env: NodeJS.ProcessEnv = process.env): Record<string, unknown> {
  const r = readPublicApiConfig(env);
  const sel = selectInventorySource(env);
  return {
    configured: r.configured,
    host: r.configured ? new URL(r.config.baseUrl).host : null,
    urlVariable: r.source.url,
    keyVariable: r.source.apiKey,
    keyFromSecretPath: r.source.apiKeyFromPath,
    keyLength: r.configured ? r.config.apiKey.length : 0,
    problem: r.configured ? null : r.reason === 'no_key' ? null : r.message,
    inventorySource: sel.kind,
    inventorySourceMode: sel.mode,
  };
}

/** Host of BITDEFENDER_BASE_URL (not a secret; shown so admins know which console is configured). */
export function baseUrlHost(env: NodeJS.ProcessEnv = process.env): string | null {
  const v = env.BITDEFENDER_BASE_URL;
  if (!v) return null;
  try {
    return new URL(v).host || null;
  } catch {
    return null;
  }
}
