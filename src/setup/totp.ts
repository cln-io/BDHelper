/**
 * RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s) for the /setup seed check.
 * Same algorithm as EDRClient.generateTOTP, but time is a parameter (testable) and the
 * seed is validated instead of silently dropping invalid characters.
 */
import crypto from 'crypto';

export const TOTP_PERIOD = 30;
export const TOTP_DIGITS = 6;
/** 16 base32 chars = 80 bits, the shortest seed authenticator apps hand out. */
export const MIN_SEED_LENGTH = 16;
export const MAX_SEED_LENGTH = 256;

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export type SeedCheck = { ok: true; seed: string } | { ok: false; reason: string };

/**
 * Normalize what an admin pastes: an `otpauth://` URI (secret= parameter) or a base32 string with
 * spaces/dashes/padding/lowercase. Returns the canonical base32 seed or a human-readable reason.
 */
export function normalizeSeed(raw: unknown): SeedCheck {
  if (typeof raw !== 'string') return { ok: false, reason: 'seed must be a string' };
  let s = raw.trim();
  if (/^otpauth:\/\//i.test(s)) {
    try {
      s = new URL(s).searchParams.get('secret') ?? '';
    } catch {
      return { ok: false, reason: 'otpauth:// URI could not be parsed' };
    }
    if (!s) return { ok: false, reason: 'otpauth:// URI has no secret= parameter' };
  }
  s = s.replace(/[\s-]+/g, '').toUpperCase().replace(/=+$/, '');
  if (!s) return { ok: false, reason: 'seed is empty' };
  if (s.length > MAX_SEED_LENGTH) return { ok: false, reason: `seed is longer than ${MAX_SEED_LENGTH} characters` };
  const bad = [...new Set(s.replace(/[A-Z2-7]/g, ''))];
  if (bad.length) {
    const digits = bad.filter(c => '0189'.includes(c));
    return {
      ok: false,
      reason: `not base32: contains ${bad.slice(0, 8).map(c => `"${c}"`).join(', ')} (allowed A-Z and 2-7${digits.length ? '; 0/1/8/9 are not base32, check for O/I/B or a hex seed' : ''})`,
    };
  }
  if (s.length < MIN_SEED_LENGTH) return { ok: false, reason: `too short: ${s.length} characters (at least ${MIN_SEED_LENGTH} expected)` };
  return { ok: true, seed: s };
}

export function base32Decode(seed: string): Buffer {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of seed) {
    const v = BASE32.indexOf(ch);
    if (v < 0) continue;
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function hotp(key: Buffer, counter: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = digest[digest.length - 1] & 0xf;
  const code = (digest.readUInt32BE(offset) & 0x7fffffff) % 10 ** TOTP_DIGITS;
  return code.toString().padStart(TOTP_DIGITS, '0');
}

/** TOTP of a normalized base32 seed at `epochMs`. */
export function totpAt(seed: string, epochMs: number): string {
  return hotp(base32Decode(seed), Math.floor(epochMs / 1000 / TOTP_PERIOD));
}

export interface TotpInfo {
  valid: boolean;
  reason?: string;
  code: string | null;
  /** Code of the next 30 s window (to match an app that already rolled over). */
  next: string | null;
  secondsLeft: number;
  period: number;
  digits: number;
  serverTime: string;
}

export function totpInfo(rawSeed: unknown, nowMs: number = Date.now()): TotpInfo {
  const secondsLeft = TOTP_PERIOD - (Math.floor(nowMs / 1000) % TOTP_PERIOD);
  const base = { secondsLeft, period: TOTP_PERIOD, digits: TOTP_DIGITS, serverTime: new Date(nowMs).toISOString() };
  const check = normalizeSeed(rawSeed);
  if (!check.ok) return { valid: false, reason: check.reason, code: null, next: null, ...base };
  return {
    valid: true,
    code: totpAt(check.seed, nowMs),
    next: totpAt(check.seed, nowMs + TOTP_PERIOD * 1000),
    ...base,
  };
}
