import { existsSync, readFileSync, readdirSync } from 'fs';
import { join } from 'path';

/**
 * Docker/Swarm secrets support with ONE variable name per setting, two conventions:
 *  - the variable's value is a path under the secrets dir → replaced by the file contents;
 *  - the variable is unset/empty and a same-named file exists in the secrets dir → filled from it.
 *
 * Every variable accepts a plain text value. When a variable is unset or empty
 * and a file with the same name exists in the secrets directory (default
 * /run/secrets, override with SECRETS_DIR), the file's contents (trailing
 * newline trimmed) are exported as that variable. So a stack can say
 * `BITDEFENDER_PASSWORD: ""` plus a Swarm secret named BITDEFENDER_PASSWORD,
 * or simply put the value in the environment. Call once, before any
 * configuration is read.
 */
const loaded = new Set<string>();
/**
 * Variables whose value is MEANT to be a path (Node/OpenSSL read them as files): never replace these with
 * file contents, even when they point under the secrets dir. NODE_EXTRA_CA_CERTS=/run/secrets/ca_certificates
 * is the canonical case: Node loaded the bundle at startup, and the diagnose must still see the path.
 */
const PATH_VALUED = /^(NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR|SECRETS_DIR)$|_(FILE|PATH|DIR)$/;
export function isPathValuedVariable(name: string): boolean { return PATH_VALUED.test(name); }
/** Variables whose value is a path under the secrets dir but the file does not exist (secret not mounted). */
const unresolvedPaths = new Map<string, string>();

export function unresolvedSecretPaths(): ReadonlyMap<string, string> {
  return unresolvedPaths;
}

/** Names that were filled from the secrets directory (for /setup/api/current's `source: 'file'`). */
export function loadedFromSecretFiles(): ReadonlySet<string> {
  return loaded;
}

export function loadSecretFiles(env: NodeJS.ProcessEnv = process.env, dir: string = env.SECRETS_DIR || '/run/secrets'): string[] {
  const found: string[] = [];
  // Convention 1: the variable's VALUE is the path of a mounted secret, e.g.
  // BITDEFENDER_MFA_SEED=/run/secrets/BDHELPER_BD_MFA_SEED → replaced by that file's contents.
  const prefix = dir.replace(/\/+$/, '') + '/';
  for (const [key, value] of Object.entries(env)) {
    if (!/^[A-Z][A-Z0-9_]*$/.test(key) || !value || !value.startsWith(prefix) || value.includes('..')) continue;
    if (isPathValuedVariable(key)) continue; // e.g. NODE_EXTRA_CA_CERTS: the path IS the value
    if (!existsSync(value)) { unresolvedPaths.set(key, value); continue; }
    unresolvedPaths.delete(key);
    try {
      env[key] = readFileSync(value, 'utf8').replace(/\r?\n+$/, '');
      found.push(key); loaded.add(key);
    } catch (err) {
      throw new Error(`${key} points at ${value} which could not be read: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  // Convention 2: an unset/empty variable is filled from the file with the SAME name in the secrets dir.
  if (!existsSync(dir)) return found.sort();
  for (const name of readdirSync(dir)) {
    if (!/^[A-Z][A-Z0-9_]*$/.test(name) || isPathValuedVariable(name)) continue; // only env-style, non-path names
    if (env[name] !== undefined && env[name] !== '') continue; // explicit text value wins
    try {
      env[name] = readFileSync(join(dir, name), 'utf8').replace(/\r?\n+$/, '');
      found.push(name); loaded.add(name);
    } catch (err) {
      throw new Error(`secret ${join(dir, name)} could not be read: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return found.sort();
}
