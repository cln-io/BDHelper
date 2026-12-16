import dns from 'dns/promises';
import net from 'net';
import http from 'http';
import https from 'https';
import type { WebhookPayload } from '../types/index.js';

// Address ranges a webhook may not target unless WEBHOOK_ALLOW_PRIVATE=true (SSRF guard)
const blocked = new net.BlockList();
for (const [addr, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
] as Array<[string, number]>) {
  blocked.addSubnet(addr, prefix, 'ipv4');
}
for (const [addr, prefix] of [
  ['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8], ['64:ff9b::', 96], ['2001:db8::', 32]
] as Array<[string, number]>) {
  blocked.addSubnet(addr, prefix, 'ipv6');
}

export function isPrivateAddress(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) return blocked.check(ip, 'ipv4');
  if (family === 6) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
    if (mapped) return blocked.check(mapped[1], 'ipv4');
    return blocked.check(ip, 'ipv6');
  }
  return true; // not an IP: treat as unsafe
}

/**
 * Submit-time check (early 400). Not sufficient on its own against DNS rebinding: delivery
 * re-validates inside the agent's `lookup` (createSafeLookup), on the addresses actually used.
 */
export async function assertSafeWebhookUrl(raw: string): Promise<URL> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('webhookUrl is not a valid URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('webhookUrl must use http or https');
  }
  if (url.username || url.password) {
    throw new Error('webhookUrl must not contain credentials');
  }
  if (process.env.WEBHOOK_ALLOW_PRIVATE === 'true') return url;

  const host = url.hostname.replace(/^\[|\]$/g, '');
  let addresses: string[];
  try {
    addresses = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true, verbatim: true })).map(a => a.address);
  } catch {
    throw new Error(`webhookUrl host '${host}' cannot be resolved`);
  }
  if (addresses.length === 0 || addresses.some(isPrivateAddress)) {
    throw new Error('webhookUrl resolves to a private, loopback or link-local address (set WEBHOOK_ALLOW_PRIVATE=true to allow)');
  }
  return url;
}

type LookupAll = (hostname: string) => Promise<Array<{ address: string; family: number }>>;
type LookupCallback = (err: NodeJS.ErrnoException | null, address: string | Array<{ address: string; family: number }>, family?: number) => void;

const systemLookupAll: LookupAll = (hostname) => dns.lookup(hostname, { all: true, verbatim: true });

/**
 * Agent `lookup` that resolves ALL addresses and refuses the connection if ANY is blocked.
 * The socket connects to exactly the addresses that were checked, so a DNS-rebinding host
 * cannot pass validation and then resolve elsewhere at connect time.
 */
export function createSafeLookup(resolveAll: LookupAll = systemLookupAll, isBlocked: (ip: string) => boolean = isPrivateAddress) {
  return (hostname: string, options: { all?: boolean } | number | undefined, callback: LookupCallback): void => {
    const wantAll = typeof options === 'object' && options !== null && options.all === true;
    resolveAll(hostname)
      .then((addrs) => {
        const allowPrivate = process.env.WEBHOOK_ALLOW_PRIVATE === 'true';
        if (addrs.length === 0) {
          throw Object.assign(new Error(`webhook host '${hostname}' did not resolve`), { code: 'ENOTFOUND' });
        }
        if (!allowPrivate && addrs.some(a => isBlocked(a.address))) {
          throw Object.assign(
            new Error(`webhook host '${hostname}' resolves to a private, loopback, link-local or unspecified address`),
            { code: 'EWEBHOOKBLOCKED' }
          );
        }
        if (wantAll) callback(null, addrs);
        else callback(null, addrs[0].address, addrs[0].family);
      })
      .catch((err: NodeJS.ErrnoException) => callback(err, '', 0));
  };
}

const WEBHOOK_TIMEOUT_MS = 10000;
const WEBHOOK_MAX_RESPONSE_BYTES = 64 * 1024;

/**
 * POST JSON over http/https with the validating lookup pinned on the agent. Redirects are
 * failures; 10 s timeout; at most 64 KB of the response is read. Resolves with the status code.
 */
export function postWebhook(
  rawUrl: string,
  payload: unknown,
  opts: { lookup?: ReturnType<typeof createSafeLookup> } = {}
): Promise<number> {
  return new Promise((resolve, reject) => {
    let url: URL;
    try {
      url = new URL(rawUrl);
    } catch {
      return reject(new Error('webhookUrl is not a valid URL'));
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return reject(new Error('webhookUrl must use http or https'));
    }
    const host = url.hostname.replace(/^\[|\]$/g, '');
    // IP literals never go through `lookup`, so check them here
    if (net.isIP(host) && process.env.WEBHOOK_ALLOW_PRIVATE !== 'true' && isPrivateAddress(host)) {
      return reject(new Error('webhookUrl targets a private, loopback, link-local or unspecified address'));
    }

    const lookup = opts.lookup ?? createSafeLookup();
    const isHttps = url.protocol === 'https:';
    const agent = isHttps
      ? new https.Agent({ lookup: lookup as any, keepAlive: false })
      : new http.Agent({ lookup: lookup as any, keepAlive: false });
    const body = Buffer.from(JSON.stringify(payload));
    const requestOptions: https.RequestOptions = {
      method: 'POST',
      agent,
      headers: {
        'Host': url.host,
        'Content-Type': 'application/json',
        'Content-Length': body.length,
        'User-Agent': 'BitdefenderEDR-Queue/2.0'
      },
      timeout: WEBHOOK_TIMEOUT_MS,
      ...(isHttps && !net.isIP(host) ? { servername: host } : {})
    };

    const req = (isHttps ? https : http).request(url, requestOptions, (res) => {
      let read = 0;
      res.on('data', (chunk: Buffer) => {
        read += chunk.length;
        if (read > WEBHOOK_MAX_RESPONSE_BYTES) res.destroy();
      });
      const done = () => {
        clearTimeout(deadline);
        agent.destroy();
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400) reject(new Error(`webhook answered redirect ${status} (redirects are not followed)`));
        else resolve(status);
      };
      res.on('end', done);
      res.on('close', done);
      res.on('error', () => done());
    });
    // Idle timeout (no socket activity) plus a total wall-clock deadline covering
    // DNS lookup, connect, and reading the response, so a slow-drip server cannot
    // hold the worker for longer than WEBHOOK_TIMEOUT_MS.
    const deadline = setTimeout(
      () => req.destroy(new Error(`webhook timed out after ${WEBHOOK_TIMEOUT_MS / 1000}s`)),
      WEBHOOK_TIMEOUT_MS
    );
    req.on('timeout', () => req.destroy(new Error(`webhook timed out after ${WEBHOOK_TIMEOUT_MS / 1000}s`)));
    req.on('error', (err) => {
      clearTimeout(deadline);
      agent.destroy();
      reject(err);
    });
    req.end(body);
  });
}

/** POST the payload; never throws (failures are logged). */
export async function sendWebhook(rawUrl: string, payload: WebhookPayload): Promise<void> {
  try {
    const status = await postWebhook(rawUrl, payload);
    const host = new URL(rawUrl).host;
    if (status < 200 || status >= 300) {
      console.error(`⚠️ [WEBHOOK] ${host} answered ${status} for job ${payload.jobId}`);
    } else {
      console.log(`🔔 [WEBHOOK] Delivered ${payload.status} for job ${payload.jobId} to ${host}`);
    }
  } catch (err) {
    console.error(`⚠️ [WEBHOOK] Delivery failed for job ${payload.jobId}:`, err instanceof Error ? err.message : String(err));
  }
}
