/**
 * /setup TOTP: RFC 6238 vectors, parity with EDRClient.generateTOTP, seed validation, endpoint.
 */
import express from 'express';
import request from 'supertest';
import { normalizeSeed, totpAt, totpInfo } from '../../src/setup/totp.js';
import { createSetupApiRouter } from '../../src/setup/routes.js';
import { EDRClient } from '../../src/client/edr-client.js';

// RFC 6238 appendix B secret "12345678901234567890" (SHA1), last 6 digits of the 8-digit vectors
const RFC_SEED = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const VECTORS: Array<[number, string]> = [
  [59, '287082'],
  [1111111109, '081804'],
  [1111111111, '050471'],
  [1234567890, '005924'],
  [2000000000, '279037'],
];

describe('totp', () => {
  it.each(VECTORS)('RFC 6238 vector at T=%i', (t, code) => {
    expect(totpAt(RFC_SEED, t * 1000)).toBe(code);
  });

  it('matches EDRClient.generateTOTP for the same instant', () => {
    const client = new EDRClient({ baseUrl: 'https://console.invalid', username: 'u', password: 'p', mfaSeed: 'JBSWY3DPEHPK3PXP' });
    const spy = jest.spyOn(Date, 'now');
    try {
      for (const t of [0, 59_000, 1_700_000_000_000, 1_780_000_015_000]) {
        spy.mockReturnValue(t);
        expect(totpAt('JBSWY3DPEHPK3PXP', t)).toBe(client.generateTOTP('JBSWY3DPEHPK3PXP'));
      }
    } finally {
      spy.mockRestore();
      client.dispose();
    }
  });

  it('normalizes spaces, lowercase, padding and otpauth URIs', () => {
    expect(normalizeSeed(' jbsw y3dp-ehpk 3pxp== ')).toEqual({ ok: true, seed: 'JBSWY3DPEHPK3PXP' });
    expect(normalizeSeed('otpauth://totp/GZ:svc?secret=JBSWY3DPEHPK3PXP&issuer=GZ')).toEqual({ ok: true, seed: 'JBSWY3DPEHPK3PXP' });
  });

  it('rejects non-base32 and short seeds with a reason', () => {
    const bad = normalizeSeed('JBSWY3DPEHPK3PX0');
    expect(bad.ok).toBe(false);
    expect(!bad.ok && bad.reason).toMatch(/not base32.*"0"/);
    const short = normalizeSeed('JBSWY3DP');
    expect(!short.ok && short.reason).toMatch(/too short/);
    expect(normalizeSeed('').ok).toBe(false);
  });

  it('totpInfo returns current + next code and the seconds left in the window', () => {
    const info = totpInfo(RFC_SEED, 1111111109 * 1000);
    expect(info).toMatchObject({ valid: true, code: '081804', next: '050471', period: 30, digits: 6, secondsLeft: 1 });
  });
});

describe('POST /setup/api/totp', () => {
  const FIXED = new Date('2033-05-18T03:33:20Z').getTime(); // T = 2000000000
  const app = express();
  app.use('/setup/api', createSetupApiRouter({ now: () => FIXED }));

  it('returns the known code for a known seed at a fixed time', async () => {
    const res = await request(app).post('/setup/api/totp').send({ seed: RFC_SEED });
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body).toEqual({
      valid: true, code: '279037', next: totpAt(RFC_SEED, FIXED + 30_000), secondsLeft: 10, period: 30, digits: 6, serverTime: '2033-05-18T03:33:20.000Z',
    });
  });

  it('reports an invalid seed without a code', async () => {
    const res = await request(app).post('/setup/api/totp').send({ seed: 'not-a-seed-0189!' });
    expect(res.status).toBe(200);
    expect(res.body.valid).toBe(false);
    expect(res.body.code).toBeNull();
    expect(res.body.reason).toMatch(/base32/);
  });

  it('never echoes the seed and never logs it', async () => {
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const err = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const res = await request(app).post('/setup/api/totp').send({ seed: RFC_SEED });
      expect(res.text).not.toContain(RFC_SEED);
      const logged = [...log.mock.calls, ...err.mock.calls].flat().map(String).join('\n');
      expect(logged).not.toContain(RFC_SEED);
    } finally {
      log.mockRestore();
      err.mockRestore();
    }
  });
});
