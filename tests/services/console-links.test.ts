/** The GravityZone incident link (src/services/console-links.ts): default template, override, refusals. Example values only. */
import {
  buildConsoleHostUrl, buildConsoleIncidentUrl, CONSOLE_URL_MAX_LENGTH, consoleHostTemplateProblem, consoleHostUrl, consoleIncidentTemplateProblem,
  consoleIncidentUrl, consoleOrigin, DEFAULT_CONSOLE_HOST_TEMPLATE, DEFAULT_CONSOLE_INCIDENT_TEMPLATE,
} from '../../src/services/console-links';

const ID = '0123456789abcdef01234567';
const BASE = 'https://console.example.test';

describe('consoleIncidentUrl', () => {
  test('default: {console origin}/#!/incidents/{24-hex id}', () => {
    expect(DEFAULT_CONSOLE_INCIDENT_TEMPLATE).toBe('{base}/#!/incidents/{id}');
    expect(consoleIncidentUrl(ID, { BITDEFENDER_BASE_URL: BASE })).toBe(`${BASE}/#!/incidents/${ID}`);
    // Only the origin of the configured URL is used (a trailing slash or path does not leak in)
    expect(consoleIncidentUrl(ID, { BITDEFENDER_BASE_URL: `${BASE}/` })).toBe(`${BASE}/#!/incidents/${ID}`);
    expect(consoleIncidentUrl(ID, { BITDEFENDER_BASE_URL: `${BASE}:8443/some/path?x=1` })).toBe(`${BASE}:8443/#!/incidents/${ID}`);
    // Upper-case hex is accepted and written in lower case (console ids are lower case)
    expect(consoleIncidentUrl(ID.toUpperCase(), { BITDEFENDER_BASE_URL: BASE })).toBe(`${BASE}/#!/incidents/${ID}`);
  });

  test('CONSOLE_INCIDENT_URL overrides the template ({base} and {id})', () => {
    expect(consoleIncidentUrl(ID, { BITDEFENDER_BASE_URL: BASE, CONSOLE_INCIDENT_URL: '{base}/gz/#!/incidents/{id}/overview' })).toBe(`${BASE}/gz/#!/incidents/${ID}/overview`);
    // A fixed host without {base} works without BITDEFENDER_BASE_URL
    expect(consoleIncidentUrl(ID, { CONSOLE_INCIDENT_URL: 'https://other-console.example.test/#!/incidents/{id}' })).toBe(`https://other-console.example.test/#!/incidents/${ID}`);
  });

  test.each([
    ['an incident number', 4711],
    ['a number as text', '4711'],
    ['23 hex', ID.slice(1)],
    ['25 hex', `${ID}0`],
    ['not hex', 'zz23456789abcdef01234567'],
    ['an id with a path', `${ID}/../x`],
    ['null', null],
    ['undefined', undefined],
  ])('no link from %s', (_n, id) => {
    expect(consoleIncidentUrl(id, { BITDEFENDER_BASE_URL: BASE })).toBeNull();
  });

  test.each([
    ['no base URL', {}],
    ['an empty base URL', { BITDEFENDER_BASE_URL: '  ' }],
    ['a base URL that is not a URL', { BITDEFENDER_BASE_URL: 'console.example.test' }],
    ['a non-http base URL', { BITDEFENDER_BASE_URL: 'ftp://console.example.test' }],
    ['a javascript: template', { BITDEFENDER_BASE_URL: BASE, CONSOLE_INCIDENT_URL: 'javascript:alert("{id}")' }],
    ['a relative template', { BITDEFENDER_BASE_URL: BASE, CONSOLE_INCIDENT_URL: '/#!/incidents/{id}' }],
    ['a template without {id}', { BITDEFENDER_BASE_URL: BASE, CONSOLE_INCIDENT_URL: '{base}/#!/incidents' }],
    ['a template with credentials', { BITDEFENDER_BASE_URL: BASE, CONSOLE_INCIDENT_URL: 'https://user:pw@console.example.test/#!/incidents/{id}' }],
  ])('null with %s', (_n, env) => {
    expect(consoleIncidentUrl(ID, env as NodeJS.ProcessEnv)).toBeNull();
  });

  test('buildConsoleIncidentUrl and consoleOrigin are pure', () => {
    expect(buildConsoleIncidentUrl(ID, { baseUrl: BASE, incidentTemplate: '' })).toBe(`${BASE}/#!/incidents/${ID}`);
    expect(consoleOrigin('http://console.example.test:8080/x')).toBe('http://console.example.test:8080');
    expect(consoleOrigin('')).toBeNull();
  });

  test('a CONSOLE_INCIDENT_URL that cannot give links is named once at startup', () => {
    expect(consoleIncidentTemplateProblem({})).toBeNull();
    expect(consoleIncidentTemplateProblem({ CONSOLE_INCIDENT_URL: '{base}/#!/incidents/{id}' })).toBeNull();
    expect(consoleIncidentTemplateProblem({ CONSOLE_INCIDENT_URL: '{base}/#!/incidents' })).toContain('no {id} placeholder');
    expect(consoleIncidentTemplateProblem({ CONSOLE_INCIDENT_URL: 'ftp://x.example.test/{id}' })).toContain('absolute http(s) URL');
  });

  test('bounded length and the plain http(s):// spelling only', () => {
    expect(CONSOLE_URL_MAX_LENGTH).toBe(200);
    const long = `{base}/${'p'.repeat(200)}/#!/incidents/{id}`;
    expect(consoleIncidentUrl(ID, { BITDEFENDER_BASE_URL: BASE, CONSOLE_INCIDENT_URL: long })).toBeNull();
    expect(consoleIncidentTemplateProblem({ BITDEFENDER_BASE_URL: BASE, CONSOLE_INCIDENT_URL: long })).toContain('at most 200 characters');
    // URL() would repair "https:host/..." into a link the dashboard refuses: refused here too
    expect(consoleIncidentUrl(ID, { CONSOLE_INCIDENT_URL: 'https:console.example.test/#!/incidents/{id}' })).toBeNull();
  });

  test('credentials: never in a link, never echoed in the startup warning', () => {
    const secret = 'https://someuser:s3cr3t-pw@console.example.test/#!/incidents/{id}';
    expect(consoleIncidentUrl(ID, { BITDEFENDER_BASE_URL: BASE, CONSOLE_INCIDENT_URL: secret })).toBeNull();
    const msg = consoleIncidentTemplateProblem({ CONSOLE_INCIDENT_URL: secret })!;
    expect(msg).toContain('without credentials');
    expect(msg).not.toContain('s3cr3t-pw');
    expect(msg).not.toContain('someuser');
    const noId = consoleIncidentTemplateProblem({ CONSOLE_INCIDENT_URL: 'https://someuser:s3cr3t-pw@console.example.test/' })!;
    expect(noId).not.toContain('s3cr3t-pw');
    // A base URL with credentials: only its origin is used, so they never reach the link
    const u = consoleIncidentUrl(ID, { BITDEFENDER_BASE_URL: 'https://someuser:s3cr3t-pw@console.example.test/x' })!;
    expect(u).toBe(`${BASE}/#!/incidents/${ID}`);
    // A {base} at a userinfo position cannot smuggle credentials in either
    expect(consoleIncidentUrl(ID, { BITDEFENDER_BASE_URL: BASE, CONSOLE_INCIDENT_URL: 'https://u:p@{id}.example.test/' })).toBeNull();
  });
});

describe('consoleHostUrl', () => {
  test('default: {console origin}/#!/network/endpoint/{24-hex protectedEntityId}', () => {
    expect(DEFAULT_CONSOLE_HOST_TEMPLATE).toBe('{base}/#!/network/endpoint/{id}');
    expect(consoleHostUrl(ID, { BITDEFENDER_BASE_URL: `${BASE}/x?y=1` })).toBe(`${BASE}/#!/network/endpoint/${ID}`);
    expect(consoleHostUrl(ID.toUpperCase(), { BITDEFENDER_BASE_URL: BASE })).toBe(`${BASE}/#!/network/endpoint/${ID}`);
    // The incident template does not leak into host links and the other way round
    const env = { BITDEFENDER_BASE_URL: BASE, CONSOLE_INCIDENT_URL: '{base}/i/{id}', CONSOLE_HOST_URL: '{base}/h/{id}' };
    expect(consoleHostUrl(ID, env)).toBe(`${BASE}/h/${ID}`);
    expect(consoleIncidentUrl(ID, env)).toBe(`${BASE}/i/${ID}`);
  });

  test('CONSOLE_HOST_URL overrides (on-premises route)', () => {
    expect(consoleHostUrl(ID, { BITDEFENDER_BASE_URL: BASE, CONSOLE_HOST_URL: '{base}/#!/network/eps/endpoint/{id}' })).toBe(`${BASE}/#!/network/eps/endpoint/${ID}`);
    expect(buildConsoleHostUrl(ID, { baseUrl: BASE, incidentTemplate: '' })).toBe(`${BASE}/#!/network/endpoint/${ID}`);
  });

  test.each([
    ['a host name', 'WS-0001'],
    ['a short id', 'pe-0001'],
    ['23 hex', ID.slice(1)],
    ['an id with a path', `${ID}/../x`],
    ['null', null],
    ['a number', 123],
  ])('no link from %s', (_n, id) => {
    expect(consoleHostUrl(id, { BITDEFENDER_BASE_URL: BASE })).toBeNull();
  });

  test.each([
    ['no base URL', {}],
    ['a javascript: template', { BITDEFENDER_BASE_URL: BASE, CONSOLE_HOST_URL: 'javascript:alert("{id}")' }],
    ['a template without {id}', { BITDEFENDER_BASE_URL: BASE, CONSOLE_HOST_URL: '{base}/#!/network' }],
    ['a template with credentials', { BITDEFENDER_BASE_URL: BASE, CONSOLE_HOST_URL: 'https://user:pw@console.example.test/#!/network/endpoint/{id}' }],
    ['a too long template', { BITDEFENDER_BASE_URL: BASE, CONSOLE_HOST_URL: `{base}/${'p'.repeat(200)}/{id}` }],
  ])('null with %s', (_n, env) => {
    expect(consoleHostUrl(ID, env as NodeJS.ProcessEnv)).toBeNull();
  });

  test('an unusable CONSOLE_HOST_URL is named once at startup, never echoed', () => {
    expect(consoleHostTemplateProblem({})).toBeNull();
    expect(consoleHostTemplateProblem({ CONSOLE_HOST_URL: '{base}/#!/network/endpoint/{id}' })).toBeNull();
    expect(consoleHostTemplateProblem({ CONSOLE_HOST_URL: '{base}/#!/network' })).toBe('CONSOLE_HOST_URL has no {id} placeholder: host links are left out');
    const msg = consoleHostTemplateProblem({ CONSOLE_HOST_URL: 'https://someuser:s3cr3t-pw@console.example.test/{id}' })!;
    expect(msg).toContain('CONSOLE_HOST_URL does not give an absolute http(s) URL');
    expect(msg).toContain('host links are left out');
    expect(msg).not.toContain('s3cr3t-pw');
    // The incident warning keeps its wording
    expect(consoleIncidentTemplateProblem({ CONSOLE_INCIDENT_URL: 'x' })).toBe('CONSOLE_INCIDENT_URL has no {id} placeholder: incident links are left out');
  });
});
