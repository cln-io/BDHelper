import { Redactor, redactedMarker, maybeBase64Decode, environmentSecrets } from '../../src/diagnostics/redact.js';

describe('diagnostics redaction', () => {
  const csrf = 'a'.repeat(40);
  const sess = 'phpsess0123456789abcdef';
  const device = 'f'.repeat(64);

  it('redacts secret keys with a length marker', () => {
    const r = new Redactor();
    const out = r.redact({ password: 'hunter22', csrfToken: csrf, nested: { authCode: '246810', PHPSESSID: sess, deviceId: device } });
    expect(out).toEqual({
      password: '<redacted:len=8>',
      csrfToken: '<redacted:len=40>',
      nested: { authCode: '<redacted:len=6>', PHPSESSID: `<redacted:len=${sess.length}>`, deviceId: '<redacted:len=64>' },
    });
  });

  it('keeps numeric exception codes but redacts TOTP-looking code strings', () => {
    const r = new Redactor();
    expect(r.redact({ type: 'exception', code: 9 })).toEqual({ type: 'exception', code: 9 });
    expect(r.redact({ data: { code: '123456', rememberDevice: false } })).toEqual({ data: { code: '<redacted:len=6>', rememberDevice: false } });
  });

  it('scrubs registered secret values anywhere inside strings', () => {
    const r = new Redactor([sess, csrf]);
    r.addSecret('654321');
    const out = r.redact({
      url: `https://console.example/webservice/CCORE/model?csrfToken=${csrf}`,
      header: `lang=en_US; PHPSESSID=${sess}`,
      frame: '421["stream-start",{"payload":{"authCode":"654321"}}]',
      list: [`x ${sess} y`],
    });
    const s = JSON.stringify(out);
    expect(s).not.toContain(csrf);
    expect(s).not.toContain(sess);
    expect(s).not.toContain('654321');
    expect(out.url).toBe(`https://console.example/webservice/CCORE/model?csrfToken=${redactedMarker(csrf)}`);
    expect(out.header).toContain('lang=en_US');
  });

  it('redacts csrfToken query params and cookie pairs even when the value was never registered', () => {
    const r = new Redactor();
    const out = r.redact({ u: '/x?csrfToken=deadbeef00&y=1', c: `PHPSESSID=abc123xyz; deviceId=${device}; lang=en_US` });
    expect(out.u).toBe('/x?csrfToken=<redacted:len=10>&y=1');
    expect(out.c).toBe(`PHPSESSID=<redacted:len=9>; deviceId=<redacted:len=64>; lang=en_US`);
  });

  it('does not mutate the input and handles cycles', () => {
    const input: Record<string, unknown> = { password: 'p4ssword', keep: 'ok' };
    input.self = input;
    const r = new Redactor();
    const out = r.redact(input) as Record<string, unknown>;
    expect(input.password).toBe('p4ssword');
    expect(out.password).toBe('<redacted:len=8>');
    expect(out.self).toBe('<circular>');
  });

  it('derives secrets from env, including the base64-decoded password', () => {
    expect(maybeBase64Decode('dGVzdC1wYXNzd29yZA==')).toBe('test-password');
    const secrets = environmentSecrets({ BITDEFENDER_PASSWORD: 'dGVzdC1wYXNzd29yZA==', BITDEFENDER_MFA_SEED: 'JBSWY3DPEHPK3PXP' } as NodeJS.ProcessEnv);
    expect(secrets).toEqual(expect.arrayContaining(['dGVzdC1wYXNzd29yZA==', 'test-password', 'JBSWY3DPEHPK3PXP']));
    const r = new Redactor(secrets);
    expect(r.redactString('error: bad password test-password for seed JBSWY3DPEHPK3PXP')).not.toMatch(/test-password|JBSWY3DPEHPK3PXP/);
  });
});
