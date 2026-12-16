/**
 * Which proxy (if any) a URL would use under HTTP(S)_PROXY / NO_PROXY, with the rules of
 * undici's EnvHttpProxyAgent and Node's NODE_USE_ENV_PROXY (lower-case variable first; an
 * https/wss target falls back to HTTP_PROXY when HTTPS_PROXY is unset):
 *
 *   NO_PROXY entries, comma or whitespace separated, optional `:port`:
 *     `*`                  everything
 *     `host.example`       exactly that host
 *     `.example` `*.example` any host ending in `.example` (not the apex itself, like undici)
 *     `10.0.0.0/8` `fd00::/8` CIDR, for an IP-literal target (curl honours these; undici does not)
 *     `10.1.2.3`           exactly that IP
 *
 * The console client (EDRClient) uses its own https.Agent and therefore connects DIRECTLY
 * whatever these variables say; fetch, curl and the NODE_USE_ENV_PROXY global agent follow them.
 */
import net from 'net';
import type { DiagProxyMode } from './types.js';

export interface ProxyDecision {
  mode: DiagProxyMode;
  /** Proxy URL with userinfo stripped, when one is configured for this scheme. */
  proxy: string | null;
  /** The variable the proxy came from (`HTTPS_PROXY`, `http_proxy`, …). */
  proxyVar: string | null;
  /** The NO_PROXY entry that exempts the target, when bypassed. */
  bypassedBy: string | null;
  /** The NO_PROXY value consulted (not a secret). */
  noProxy: string | null;
}

function pick(env: NodeJS.ProcessEnv, names: string[]): { name: string; value: string } | null {
  for (const name of names) {
    const v = env[name];
    if (typeof v === 'string' && v.trim()) return { name, value: v.trim() };
  }
  return null;
}

/** `scheme://host:port` of a proxy URL, never its userinfo. */
export function stripProxyUserinfo(raw: string): string {
  try {
    const u = new URL(raw);
    return `${u.protocol}//${u.host}`;
  } catch {
    return raw.replace(/\/\/[^@/]*@/, '//');
  }
}

function defaultPort(protocol: string): number {
  return protocol === 'http:' || protocol === 'ws:' ? 80 : 443;
}

/** Does one NO_PROXY entry exempt host:port? */
export function noProxyEntryMatches(entryRaw: string, host: string, port: number): boolean {
  let entry = entryRaw.trim().toLowerCase();
  if (!entry) return false;
  if (entry === '*') return true;
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  // CIDR (IPv4 / IPv6): only an IP-literal target can match.
  const slash = entry.indexOf('/');
  if (slash > 0) {
    const base = entry.slice(0, slash).replace(/^\[|\]$/g, '');
    const bits = Number(entry.slice(slash + 1));
    const fam = net.isIP(base);
    const hfam = net.isIP(h);
    if (!fam || !hfam || fam !== hfam || !Number.isInteger(bits)) return false;
    const bl = new net.BlockList();
    try {
      bl.addSubnet(base, bits, fam === 6 ? 'ipv6' : 'ipv4');
    } catch {
      return false;
    }
    return bl.check(h, hfam === 6 ? 'ipv6' : 'ipv4');
  }
  // Optional :port (an IPv6 literal needs brackets to carry one).
  let entryPort = 0;
  const bracket = /^\[([^\]]+)\](?::(\d+))?$/.exec(entry);
  if (bracket) {
    entry = bracket[1];
    entryPort = bracket[2] ? Number(bracket[2]) : 0;
  } else if (!net.isIPv6(entry)) {
    const m = /^(.+):(\d+)$/.exec(entry);
    if (m) {
      entry = m[1];
      entryPort = Number(m[2]);
    }
  }
  if (entryPort && entryPort !== port) return false;
  if (entry.startsWith('*.') || entry.startsWith('.')) {
    const suffix = entry.startsWith('*') ? entry.slice(1) : entry;
    return h.endsWith(suffix);
  }
  return h === entry;
}

/** Proxy decision for `url` under `env` (see the module comment for the rules). */
export function proxyFor(url: string, env: NodeJS.ProcessEnv = process.env): ProxyDecision {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return { mode: 'none', proxy: null, proxyVar: null, bypassedBy: null, noProxy: null };
  }
  const secure = u.protocol === 'https:' || u.protocol === 'wss:';
  const chosen = secure
    ? pick(env, ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY'])
    : pick(env, ['http_proxy', 'HTTP_PROXY']);
  const np = pick(env, ['no_proxy', 'NO_PROXY']);
  const noProxy = np ? np.value : null;
  if (!chosen) return { mode: 'none', proxy: null, proxyVar: null, bypassedBy: null, noProxy };
  const port = u.port ? Number(u.port) : defaultPort(u.protocol);
  const host = u.hostname;
  const entries = noProxy ? noProxy.split(/[\s,]+/).filter(Boolean) : [];
  const hit = entries.find(e => noProxyEntryMatches(e, host, port)) ?? null;
  return {
    mode: hit ? 'bypassed' : 'proxy',
    proxy: stripProxyUserinfo(chosen.value),
    proxyVar: chosen.name,
    bypassedBy: hit,
    noProxy,
  };
}
