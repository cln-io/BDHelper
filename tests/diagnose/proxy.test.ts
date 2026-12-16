import { noProxyEntryMatches, proxyFor } from '../../src/diagnose/proxy.js';

describe('proxyFor', () => {
  const P = { HTTPS_PROXY: 'http://u:secret@proxy.corp:8443', HTTP_PROXY: 'http://proxy-http.corp:8080' };
  it.each([
    ['no proxy configured', {}, 'https://gz.example.test', 'none', null],
    ['proxy applies', P, 'https://gz.example.test', 'proxy', null],
    ['exact host', { ...P, NO_PROXY: 'gz.example.test' }, 'https://gz.example.test', 'bypassed', 'gz.example.test'],
    ['exact host does not cover a subdomain', { ...P, NO_PROXY: 'example.test' }, 'https://gz.example.test', 'proxy', null],
    ['leading-dot suffix', { ...P, NO_PROXY: 'localhost, .example.test' }, 'https://gz.example.test', 'bypassed', '.example.test'],
    ['wildcard suffix', { ...P, NO_PROXY: '*.example.test,localhost' }, 'https://gz.example.test', 'bypassed', '*.example.test'],
    ['suffix must match a label boundary', { ...P, NO_PROXY: '.example.test' }, 'https://gzexample.test', 'proxy', null],
    ['star bypasses everything', { ...P, NO_PROXY: '*' }, 'https://anything.example', 'bypassed', '*'],
    ['CIDR v4 for an IP target', { ...P, NO_PROXY: '10.0.0.0/8' }, 'https://10.20.30.40', 'bypassed', '10.0.0.0/8'],
    ['CIDR does not match outside', { ...P, NO_PROXY: '10.0.0.0/8' }, 'https://11.0.0.1', 'proxy', null],
    ['CIDR v6', { ...P, NO_PROXY: 'fd00::/8' }, 'https://[fd12::1]', 'bypassed', 'fd00::/8'],
    ['CIDR never matches a hostname', { ...P, NO_PROXY: '10.0.0.0/8' }, 'https://gz.example.test', 'proxy', null],
    ['port-qualified entry, same port', { ...P, NO_PROXY: 'gz.example.test:443' }, 'https://gz.example.test', 'bypassed', 'gz.example.test:443'],
    ['port-qualified entry, other port', { ...P, NO_PROXY: 'gz.example.test:8443' }, 'https://gz.example.test', 'proxy', null],
    ['lower-case no_proxy wins', { ...P, no_proxy: '.example.test', NO_PROXY: 'other' }, 'https://gz.example.test', 'bypassed', '.example.test'],
    ['case-insensitive host', { ...P, NO_PROXY: '.EXAMPLE.TEST' }, 'https://GZ.example.test', 'bypassed', '.EXAMPLE.TEST'],
  ])('%s', (_n, env, url, mode, by) => {
    const d = proxyFor(url, env as NodeJS.ProcessEnv);
    expect(d.mode).toBe(mode);
    expect(d.bypassedBy).toBe(by);
  });

  it('https falls back to HTTP_PROXY, strips userinfo, wss counts as https', () => {
    expect(proxyFor('https://x.example', { HTTP_PROXY: 'http://a:b@p:1' })).toMatchObject({ mode: 'proxy', proxy: 'http://p:1', proxyVar: 'HTTP_PROXY' });
    expect(proxyFor('https://x.example', { HTTPS_PROXY: 'http://u:secret@proxy.corp:8443' }).proxy).toBe('http://proxy.corp:8443');
    expect(proxyFor('wss://wbs.example/', { HTTPS_PROXY: 'http://p:1' }).mode).toBe('proxy');
    expect(proxyFor('http://x.example', { HTTPS_PROXY: 'http://p:1' }).mode).toBe('none');
  });

  it('entry matcher edge cases', () => {
    expect(noProxyEntryMatches('', 'a', 443)).toBe(false);
    expect(noProxyEntryMatches('[::1]:443', '::1', 443)).toBe(true);
    expect(noProxyEntryMatches('10.1.2.3', '10.1.2.3', 443)).toBe(true);
    expect(noProxyEntryMatches('10.0.0.0/99', '10.1.2.3', 443)).toBe(false);
  });
});
