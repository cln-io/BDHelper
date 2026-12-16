/**
 * The console connectivity PLAN the runner (./runner.ts) walks: where the console is and with
 * which credentials, built either from the RUNNING configuration (this process's BITDEFENDER_*
 * variables, decoded exactly like the server does at startup) or from the values posted by the
 * /setup/ form. Names, set/unset and source only ever leave the server; values never do.
 */
import { maybeBase64Decode } from '../diagnostics/redact.js';
import { unresolvedSecretPaths } from '../server/secret-env.js';
import { KEY_VARS, normalizeApiUrl, readPublicApiConfig, URL_VARS, type PublicApiConfig } from '../inventory/public-api-client.js';
import { loadedFromSecretFiles } from '../server/secret-env.js';
import { normalizeSeed } from '../setup/totp.js';
import type { DiagSource } from './types.js';

/** Validated console input; `password` is the plaintext password (already base64-decoded). */
export interface ConsoleInput {
  baseUrl: string;
  username: string;
  password: string;
  mfaSeed: string;
  wsUrl?: string;
  tlsInsecure: boolean;
  /** Send plaintext credentials instead of RSA-encrypted ones (BITDEFENDER_PLAINTEXT_LOGIN). */
  plaintextLogin?: boolean;
  /** Run the Socket.IO connect + authenticate step (default true; ?ws=false skips it). */
  wsProbe: boolean;
}

/** @deprecated name kept for the /setup validate alias and its callers. */
export type ValidateInput = ConsoleInput;

/** Where the config step says a value came from. NAMES only, never values. */
export interface DiagConfigKey {
  key: string;
  set: boolean;
  source: 'env' | 'file' | 'form' | 'default';
}

export interface ConsolePlan {
  source: DiagSource;
  config: DiagConfigKey[];
  /** Required settings that are unset: the report is `not_configured`. */
  missing: string[];
  /** Settings that are set but unusable (fixed messages, never the values). */
  invalid: Record<string, string>;
  /** Usable input (null when missing / invalid). */
  input: ConsoleInput | null;
  warnings: string[];
  /** Console origin when it parses (for the report target even if other keys are missing). */
  baseUrl: string | null;
  /** Optional endpoint id: the ws step then also sends stream-start (no command is typed). */
  endpointId?: string;
  /** GravityZone Public API key check (`api_key` step); absent/null = no key configured, no step. */
  apiKey?: ApiKeyPlan | null;
}

/** What the `api_key` step checks: a usable config, or why there is none (fixed messages). */
export interface ApiKeyPlan {
  source: DiagSource;
  config: PublicApiConfig | null;
  /** Set when config is null: what is missing / invalid (names only, never values). */
  problem: string | null;
  vars: DiagConfigKey[];
  warnings: string[];
  /** Console origin (to warn when the API host is the console host but proxied). */
  consoleUrl: string | null;
}

function apiVarKeys(env: NodeJS.ProcessEnv, fromFiles: ReadonlySet<string>): DiagConfigKey[] {
  return [...URL_VARS, ...KEY_VARS, 'BITDEFENDER_API_TIMEOUT_MS', 'INVENTORY_SOURCE'].map(key => {
    const set = typeof env[key] === 'string' && (env[key] as string).trim().length > 0;
    return { key, set, source: !set ? 'default' : fromFiles.has(key) ? 'file' : 'env' } as DiagConfigKey;
  }).filter(k => k.set || k.key === 'BITDEFENDER_API_URL' || k.key === 'BITDEFENDER_API_KEY');
}

/** The running process's Public API settings; null when no key is set at all (no step). */
export function apiKeyPlanFromEnv(env: NodeJS.ProcessEnv = process.env, fromFiles: ReadonlySet<string> = loadedFromSecretFiles()): ApiKeyPlan | null {
  const r = readPublicApiConfig(env);
  const base = parseBaseUrl(env.BITDEFENDER_BASE_URL);
  const common = { source: 'running' as const, vars: apiVarKeys(env, fromFiles), consoleUrl: base.ok ? base.value : null };
  if (!r.configured && r.reason === 'no_key') return null;
  if (!r.configured) return { ...common, config: null, problem: r.message, warnings: [] };
  return { ...common, config: r.config, problem: null, warnings: r.warnings };
}

/** /setup form values {apiUrl, apiKey, tlsInsecure} → plan, or per-field messages. */
export function apiKeyPlanFromBody(b: Body, consoleUrl: string | null): { plan: ApiKeyPlan } | { fields: Record<string, string> } {
  const fields: Record<string, string> = {};
  const apiKey = typeof b.apiKey === 'string' ? b.apiKey.trim() : '';
  if (!apiKey) fields.apiKey = 'API key is required';
  else if (apiKey.length > 512) fields.apiKey = 'API key is too long';
  const rawUrl = typeof b.apiUrl === 'string' && b.apiUrl.trim() ? b.apiUrl : consoleUrl;
  const url = rawUrl ? normalizeApiUrl(rawUrl) : { ok: false as const, reason: 'API URL is required (or fill in the console URL)' };
  if (!url.ok) fields.apiUrl = url.reason;
  if (Object.keys(fields).length || !url.ok) return { fields };
  const tlsInsecure = bool(b.tlsInsecure);
  return {
    plan: {
      source: 'form',
      config: { baseUrl: url.value, apiKey, tlsInsecure, timeoutMs: 20_000 },
      problem: null,
      vars: [
        { key: 'BITDEFENDER_API_URL', set: typeof b.apiUrl === 'string' && b.apiUrl.trim().length > 0, source: typeof b.apiUrl === 'string' && b.apiUrl.trim() ? 'form' : 'default' },
        { key: 'BITDEFENDER_API_KEY', set: true, source: 'form' },
      ],
      warnings: typeof b.apiUrl === 'string' && b.apiUrl.trim() ? [] : ['No API URL given: the console URL is used.'],
      consoleUrl,
    },
  };
}

type Body = Record<string, unknown>;

export const REQUIRED_KEYS = ['BITDEFENDER_BASE_URL', 'BITDEFENDER_USERNAME', 'BITDEFENDER_PASSWORD', 'BITDEFENDER_MFA_SEED'] as const;
const OPTIONAL_KEYS = ['BITDEFENDER_WS_URL', 'BITDEFENDER_TLS_INSECURE', 'BITDEFENDER_PLAINTEXT_LOGIN'] as const;

export function bool(v: unknown): boolean {
  return v === true || v === 'true' || v === 'on' || v === 1;
}

/** https://host[:port] only: the client ignores any path, so a path is a mistake worth flagging. */
export function parseBaseUrl(raw: unknown): { ok: true; value: string } | { ok: false; reason: string } {
  if (typeof raw !== 'string' || !raw.trim()) return { ok: false, reason: 'Console URL is required' };
  if (raw.length > 512) return { ok: false, reason: 'Console URL is too long' };
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return { ok: false, reason: 'Not a valid URL (expected https://console.example.com)' };
  }
  if (u.protocol !== 'https:') return { ok: false, reason: 'Must start with https://' };
  if (u.username || u.password) return { ok: false, reason: 'Must not contain credentials' };
  if ((u.pathname && u.pathname !== '/') || u.search || u.hash) return { ok: false, reason: `Use the console origin only (${u.origin}), without a path` };
  return { ok: true, value: u.origin };
}

export function parseWsUrl(raw: unknown): { ok: true; value?: string } | { ok: false; reason: string } {
  if (raw === undefined || raw === null || (typeof raw === 'string' && !raw.trim())) return { ok: true };
  if (typeof raw !== 'string' || raw.length > 512) return { ok: false, reason: 'WebSocket URL is invalid' };
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== 'wss:' && u.protocol !== 'https:') return { ok: false, reason: 'Must start with wss:// (or https://)' };
  } catch {
    return { ok: false, reason: 'Not a valid URL (expected wss://wbs.example.com/services-v2/?EIO=4&transport=websocket)' };
  }
  return { ok: true, value: raw.trim() };
}

/** 24-hex style endpoint id for the optional ws stream-start, or a reason. */
export function parseEndpointId(raw: unknown): { ok: true; value?: string } | { ok: false; reason: string } {
  if (raw === undefined || raw === null || raw === '') return { ok: true };
  if (typeof raw !== 'string' || !/^[A-Za-z0-9_-]{6,64}$/.test(raw)) return { ok: false, reason: 'endpointId must be the endpoint id (specifics.endpointId), not a hostname' };
  return { ok: true, value: raw };
}

/** Body of the /setup form → console input, or per-field messages (fixed strings, never the values). */
export function parseValidateBody(b: Body, wsProbe: boolean): { input: ConsoleInput } | { fields: Record<string, string> } {
  const fields: Record<string, string> = {};
  const base = parseBaseUrl(b.baseUrl);
  if (!base.ok) fields.baseUrl = base.reason;
  const username = typeof b.username === 'string' ? b.username.trim() : '';
  if (!username) fields.username = 'Username is required';
  else if (username.length > 256) fields.username = 'Username is too long';
  let password = typeof b.password === 'string' ? b.password : '';
  if (!password) fields.password = 'Password is required';
  else if (password.length > 1024) fields.password = 'Password is too long';
  else if (bool(b.passwordIsBase64)) {
    const dec = maybeBase64Decode(password.trim());
    if (dec === undefined) fields.password = 'Not valid base64 (untick "password is already base64" to enter the plain password)';
    else password = dec;
  }
  const seed = normalizeSeed(b.mfaSeed);
  if (!seed.ok) fields.mfaSeed = `MFA seed: ${seed.reason}`;
  const ws = parseWsUrl(b.wsUrl);
  if (!ws.ok) fields.wsUrl = ws.reason;
  if (Object.keys(fields).length || !base.ok || !seed.ok || !ws.ok) return { fields };
  return { input: { baseUrl: base.value, username, password, mfaSeed: seed.seed, wsUrl: ws.value, tlsInsecure: bool(b.tlsInsecure), plaintextLogin: bool(b.plaintextLogin), wsProbe } };
}

/** The process's own configuration as console input (values stay server-side). */
export function inputFromEnv(env: NodeJS.ProcessEnv, wsProbe: boolean): { input: ConsoleInput; warnings: string[] } | { missing: string[]; fields?: Record<string, string> } {
  const missing = REQUIRED_KEYS.filter(n => !env[n]);
  if (missing.length) return { missing };
  const fields: Record<string, string> = {};
  const base = parseBaseUrl(env.BITDEFENDER_BASE_URL);
  if (!base.ok) fields.BITDEFENDER_BASE_URL = base.reason;
  const seed = normalizeSeed(env.BITDEFENDER_MFA_SEED);
  if (!seed.ok) fields.BITDEFENDER_MFA_SEED = seed.reason;
  // A value that is a path under /run/secrets whose file does not exist: the secret is not mounted in the service
  for (const [key, file] of unresolvedSecretPaths()) {
    if (key in fields || ['BITDEFENDER_BASE_URL', 'BITDEFENDER_USERNAME', 'BITDEFENDER_PASSWORD', 'BITDEFENDER_MFA_SEED', 'BITDEFENDER_API_KEY', 'DIAGNOSE_TOKEN'].includes(key)) {
      fields[key] = `is set to ${file} but that file does not exist in the container: the secret is not mounted in the service (add it to the service's secrets: list, with the same name as the file)`;
    }
  }
  const ws = parseWsUrl(env.BITDEFENDER_WS_URL);
  if (!ws.ok) fields.BITDEFENDER_WS_URL = ws.reason;
  if (!base.ok || !seed.ok || !ws.ok) return { missing: [], fields };
  const rawPw = env.BITDEFENDER_PASSWORD as string;
  const warnings: string[] = [];
  // Decode exactly like the server does at startup, and say so when it is not clean base64.
  if (maybeBase64Decode(rawPw) === undefined) warnings.push('BITDEFENDER_PASSWORD does not round-trip as base64: the server decodes it anyway, so the password it uses is probably garbled. Store base64 of the password.');
  return {
    input: {
      baseUrl: base.value,
      username: (env.BITDEFENDER_USERNAME as string).trim(),
      password: Buffer.from(rawPw, 'base64').toString('utf8'),
      mfaSeed: seed.seed,
      wsUrl: ws.value,
      tlsInsecure: env.BITDEFENDER_TLS_INSECURE === 'true',
      plaintextLogin: env.BITDEFENDER_PLAINTEXT_LOGIN === 'true',
      wsProbe,
    },
    warnings,
  };
}

function envConfigKeys(env: NodeJS.ProcessEnv, fromFiles: ReadonlySet<string>): DiagConfigKey[] {
  return [...REQUIRED_KEYS, ...OPTIONAL_KEYS].map(key => {
    const set = typeof env[key] === 'string' && (env[key] as string).length > 0;
    return { key, set, source: !set ? 'default' : fromFiles.has(key) ? 'file' : 'env' };
  });
}

export interface PlanOptions {
  wsProbe?: boolean;
  endpointId?: string;
  /** Form plans: the Public API values posted with the console values. */
  apiKey?: ApiKeyPlan | null;
}

/** Plan for the RUNNING configuration. */
export function planFromEnv(env: NodeJS.ProcessEnv = process.env, opts: PlanOptions = {}, fromFiles: ReadonlySet<string> = loadedFromSecretFiles()): ConsolePlan {
  const parsed = inputFromEnv(env, opts.wsProbe !== false);
  const base = parseBaseUrl(env.BITDEFENDER_BASE_URL);
  const common = { source: 'running' as const, config: envConfigKeys(env, fromFiles), baseUrl: base.ok ? base.value : null, endpointId: opts.endpointId, apiKey: apiKeyPlanFromEnv(env, fromFiles) };
  if ('missing' in parsed) return { ...common, missing: parsed.missing, invalid: parsed.fields ?? {}, input: null, warnings: [] };
  return { ...common, missing: [], invalid: {}, input: parsed.input, warnings: parsed.warnings };
}

/** Plan for already-validated /setup form values. */
export function planFromInput(input: ConsoleInput, opts: PlanOptions = {}): ConsolePlan {
  const config: DiagConfigKey[] = [
    ...REQUIRED_KEYS.map(key => ({ key, set: true, source: 'form' as const })),
    { key: 'BITDEFENDER_WS_URL', set: Boolean(input.wsUrl), source: input.wsUrl ? 'form' : 'default' },
    { key: 'BITDEFENDER_TLS_INSECURE', set: input.tlsInsecure, source: input.tlsInsecure ? 'form' : 'default' },
    { key: 'BITDEFENDER_PLAINTEXT_LOGIN', set: Boolean(input.plaintextLogin), source: input.plaintextLogin ? 'form' : 'default' },
  ];
  return { source: 'form', config, missing: [], invalid: {}, input: { ...input, wsProbe: opts.wsProbe ?? input.wsProbe }, warnings: [], baseUrl: input.baseUrl, endpointId: opts.endpointId, apiKey: opts.apiKey ?? null };
}
