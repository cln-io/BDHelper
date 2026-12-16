/**
 * The real swagger-jsdoc spec over the real sources: no YAML errors, every live route documented,
 * no removed route documented.
 */
import swaggerJsdoc from 'swagger-jsdoc';
import { swaggerApis, UNPUBLISHED_ROUTE_PREFIXES } from '../../src/server/swagger-config.js';
import fs from 'fs';
import request from 'supertest';
import { EDRAPIServer } from '../../src/server/api-server.js';

jest.unmock('swagger-jsdoc');
jest.unmock('../../src/server/swagger-config.js');
jest.mock('../../src/client/edr-client.js');

/** METHOD /path for every route registered on the Express app (`:id` and the `*name` wildcard → `{id}` / `{name}`) */
function registeredRoutes(app: any): string[] {
  const out: string[] = [];
  const walk = (stack: any[], prefix: string) => {
    for (const layer of stack) {
      if (layer.route) {
        const paths = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path];
        for (const p of paths) for (const m of Object.keys(layer.route.methods)) {
          out.push(`${m.toUpperCase()} ${(prefix + (p === '/' && prefix ? '' : p)).replace(/[:*]([A-Za-z]+)/g, '{$1}')}`);
        }
      } else if (layer.name === 'router' && layer.handle?.stack) {
        // Express 5 (router 2): the mount path is the layer's rawPath ('/' for an unmounted router)
        walk(layer.handle.stack, prefix + (typeof layer.rawPath === 'string' && layer.rawPath !== '/' ? layer.rawPath : ''));
      }
    }
  };
  walk(app.router.stack, '');
  return [...new Set(out)].sort();
}

/**
 * Routes kept out of the published spec on purpose (the admin-only setup page and its API, see
 * UNPUBLISHED_ROUTE_PREFIXES). The consistency checks below exempt exactly these; any other registered route
 * still has to be documented.
 */
/** The docs viewer pages (/api-docs, /api-docs/{viewer}, /api-docs/assets/{file}): HTML/JS, not API operations */
const docsViewerRoute = (r: string): boolean => /^GET \/api-docs(\/.*)?$/.test(r);

const unpublished = (r: string): boolean => {
  const p = r.slice(r.indexOf(' ') + 1);
  return UNPUBLISHED_ROUTE_PREFIXES.some(pre => p === pre.replace(/\/$/, '') || p.startsWith(pre));
};

function buildSpec(): { spec: { paths: Record<string, Record<string, unknown>> }; warnings: string[] } {
  const warnings: string[] = [];
  const spyWarn = jest.spyOn(console, 'warn').mockImplementation((...a: unknown[]) => { warnings.push(a.join(' ')); });
  const spyLog = jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { warnings.push(a.join(' ')); });
  const spyInfo = jest.spyOn(console, 'info').mockImplementation((...a: unknown[]) => { warnings.push(a.join(' ')); });
  const spyErr = jest.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { warnings.push(a.join(' ')); });
  try {
    const spec = swaggerJsdoc({ definition: { openapi: '3.0.0', info: { title: 't', version: '1' } }, apis: swaggerApis('src'), failOnErrors: true }) as any;
    return { spec, warnings };
  } finally {
    spyWarn.mockRestore();
    spyLog.mockRestore();
    spyInfo.mockRestore();
    spyErr.mockRestore();
  }
}

describe('swagger spec', () => {
  const { spec, warnings } = buildSpec();
  const ops = Object.entries(spec.paths).flatMap(([p, o]) => Object.keys(o).map(m => `${m.toUpperCase()} ${p}`)).sort();

  it('builds without warnings', () => {
    expect(warnings).toEqual([]);
  });

  it('documents the routes that YAML errors used to drop', () => {
    expect(ops).toEqual(expect.arrayContaining(['GET /api/devices/{id}', 'POST /api/devices/{id}/upload', 'GET /api/quarantine']));
  });

  it('documents new routes and not removed ones', () => {
    expect(ops).toEqual(expect.arrayContaining([
      'GET /api/incidents/{id}/risks', 'GET /api/incidents/{id}/actions',
      'GET /api/diagnose', 'POST /api/diagnose/rpc', 'POST /api/diagnose/ws', 'GET /api/diagnose/har-expectations',
      'GET /dashboard/api/me', 'POST /dashboard/api/requests', 'GET /dashboard/api/requests',
      'GET /api/inventory/hosts/{id}/presence',
    ]));
    for (const gone of ['/api/websocket/health', '/api/websocket/diagnose', '/api/websocket/monitor', '/api/devices/{id}/remote-access',
      '/api/endpoints/{id}/details', '/api/risks/summary', '/api/actions']) {
      expect(spec.paths[gone]).toBeUndefined();
    }
  });

  it('lists the operations (snapshot of the documented surface)', () => {
    expect(ops.length).toBeGreaterThan(40);
  });

  it('documents exactly the routes the server registers', async () => {
    process.env.BITDEFENDER_MFA_SEED = 'JBSWY3DPEHPK3PXP';
    process.env.NODE_ENV = 'test';
    const server = new EDRAPIServer();
    try {
      const all = registeredRoutes((server as any).app).filter(r => r !== 'GET /api-docs.json' && !docsViewerRoute(r));
      // Explicit exclusion: the setup routes are registered but must not be published. Guard against the
      // exclusion matching nothing (a renamed prefix) or swallowing other routes.
      const hidden = all.filter(unpublished);
      // The full hidden set is listed so a new /setup route (or a public route moved under it) is a conscious decision
      expect(hidden).toEqual([
        'GET /setup/api/bundle', 'GET /setup/api/connectivity', 'GET /setup/api/current', 'GET /setup/api/state',
        'POST /setup/api/apikey', 'POST /setup/api/connectivity', 'POST /setup/api/reset-login', 'POST /setup/api/totp',
        'POST /setup/api/validate', 'POST /setup/api/validate-current',
      ]);
      expect(ops.filter(unpublished)).toEqual([]);
      const live = all.filter(r => !unpublished(r));
      const retired = ['GET /api/risks/summary', 'GET /api/actions'];
      expect(live.filter(r => !ops.includes(r) && !retired.includes(r))).toEqual([]);
      expect(ops.filter(r => !live.includes(r))).toEqual([]);
      // The raw spec endpoint serves the same surface, with the server URL taken from the request
      const res = await request((server as any).app).get('/api-docs.json').set('Host', 'bdhelper.example');
      expect(res.status).toBe(200);
      const served = Object.entries(res.body.paths as Record<string, object>).flatMap(([p, o]) => Object.keys(o).map(m => `${m.toUpperCase()} ${p}`)).sort();
      expect(served).toEqual(ops);
      expect(JSON.stringify(res.body)).not.toMatch(/\/setup\/|"Setup"/);
      expect(res.body.servers).toEqual([expect.objectContaining({ url: 'http://bdhelper.example' })]);
    } finally {
      await server.stop();
    }
  });

  it('README route table lists exactly the registered routes', async () => {
    const readme = fs.readFileSync('README.md', 'utf8');
    const documented = new Set<string>();
    for (const line of readme.split('\n')) {
      const m = line.match(/^\| ((?:GET|POST|DELETE|PUT|PATCH)(?: \/ (?:GET|POST|DELETE|PUT|PATCH))*) \| (`[^|]+`) \|/);
      if (!m) continue;
      const paths = [...m[2].matchAll(/`([^`]+)`/g)].map(x => x[1]);
      for (const verb of m[1].split(' / ')) for (const p of paths) documented.add(`${verb} ${p}`);
    }
    const server = new EDRAPIServer();
    try {
      // The setup routes are not advertised in the README either (same exclusion as the spec)
      const live = registeredRoutes((server as any).app).filter(r => !docsViewerRoute(r) && !unpublished(r));
      expect([...documented].filter(unpublished)).toEqual([]);
      expect(live.filter(r => !documented.has(r))).toEqual([]);
      expect([...documented].filter(r => !live.includes(r))).toEqual([]);
    } finally {
      await server.stop();
    }
  });

  it('README env table lists exactly the variables in .env.example', () => {
    const example = new Set([...fs.readFileSync('.env.example', 'utf8').matchAll(/^(?:# ?)?([A-Z][A-Z0-9_]+)=/gm)].map(m => m[1]));
    const readme = fs.readFileSync('README.md', 'utf8');
    const section = readme.slice(readme.indexOf('## Configuration'), readme.indexOf('## Security'));
    const table = new Set<string>();
    for (const line of section.split('\n')) {
      const cell = line.match(/^\| ([^|]+) \|/);
      if (cell) for (const m of cell[1].matchAll(/`([A-Z][A-Z0-9_]+)`/g)) table.add(m[1]);
    }
    expect([...table].sort()).toEqual([...example].sort());
  });
});
