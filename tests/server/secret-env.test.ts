import { mkdtempSync, writeFileSync, mkdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { loadSecretFiles } from '../../src/server/secret-env';

describe('loadSecretFiles (/run/secrets/<NAME> fallback)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-'));
  writeFileSync(join(dir, 'BITDEFENDER_PASSWORD'), 'c2VjcmV0\n');
  writeFileSync(join(dir, 'BITDEFENDER_USERNAME'), 'svc-account');
  writeFileSync(join(dir, 'lowercase-ignored'), 'x');

  it('fills an unset or empty variable from the same-named secret file', () => {
    const env: NodeJS.ProcessEnv = { BITDEFENDER_USERNAME: '' };
    expect(loadSecretFiles(env, dir)).toEqual(['BITDEFENDER_PASSWORD', 'BITDEFENDER_USERNAME']);
    expect(env.BITDEFENDER_PASSWORD).toBe('c2VjcmV0');
    expect(env.BITDEFENDER_USERNAME).toBe('svc-account');
    expect(env['lowercase-ignored']).toBeUndefined();
  });

  it('keeps an explicit text value over the secret file', () => {
    const env: NodeJS.ProcessEnv = { BITDEFENDER_USERNAME: 'from-env' };
    loadSecretFiles(env, dir);
    expect(env.BITDEFENDER_USERNAME).toBe('from-env');
    expect(env.BITDEFENDER_PASSWORD).toBe('c2VjcmV0');
  });

  it('is a no-op when the secrets directory does not exist', () => {
    const env: NodeJS.ProcessEnv = {};
    expect(loadSecretFiles(env, join(dir, 'missing'))).toEqual([]);
  });

  it('honours SECRETS_DIR', () => {
    const other = join(dir, 'other'); mkdirSync(other); writeFileSync(join(other, 'DIAGNOSE_TOKEN'), 'tok\n');
    const env: NodeJS.ProcessEnv = { SECRETS_DIR: other };
    expect(loadSecretFiles(env)).toEqual(['DIAGNOSE_TOKEN']);
    expect(env.DIAGNOSE_TOKEN).toBe('tok');
  });

  it('replaces a value that is a path under the secrets dir with the file contents (secret-path convention)', () => {
    writeFileSync(join(dir, 'BDHELPER_BD_MFA_SEED'), 'JBSWY3DPEHPK3PXP\n');
    const env: NodeJS.ProcessEnv = { BITDEFENDER_MFA_SEED: join(dir, 'BDHELPER_BD_MFA_SEED'), BITDEFENDER_BASE_URL: 'https://x' };
    expect(loadSecretFiles(env, dir)).toContain('BITDEFENDER_MFA_SEED');
    expect(env.BITDEFENDER_MFA_SEED).toBe('JBSWY3DPEHPK3PXP');
    expect(env.BITDEFENDER_BASE_URL).toBe('https://x');
  });

  it('leaves a path value alone when the file does not exist', () => {
    const env: NodeJS.ProcessEnv = { DIAGNOSE_TOKEN: join(dir, 'nope-secret') };
    loadSecretFiles(env, dir);
    expect(env.DIAGNOSE_TOKEN).toBe(join(dir, 'nope-secret'));
  });

  it('never replaces a path-valued variable such as NODE_EXTRA_CA_CERTS (Node reads the file itself)', () => {
    writeFileSync(join(dir, 'ca_certificates'), '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n');
    writeFileSync(join(dir, 'QUEUE_DB_PATH'), '/app/data/queue.db');
    const env: NodeJS.ProcessEnv = { NODE_EXTRA_CA_CERTS: join(dir, 'ca_certificates'), SSL_CERT_FILE: join(dir, 'ca_certificates'), QUEUE_DB_PATH: '' };
    const found = loadSecretFiles(env, dir);
    expect(env.NODE_EXTRA_CA_CERTS).toBe(join(dir, 'ca_certificates'));
    expect(env.SSL_CERT_FILE).toBe(join(dir, 'ca_certificates'));
    expect(env.QUEUE_DB_PATH).toBe('');
    expect(found).not.toContain('NODE_EXTRA_CA_CERTS');
    expect(found).not.toContain('QUEUE_DB_PATH');
  });
});
