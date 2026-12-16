/**
 * MCP usage recording: the argument preview / keys / schema issues (src/mcp/usage.ts), the registry's best-effort
 * audit (never awaited, never failing the call; args_preview on failed calls only) and the audit of calls the SDK
 * refused before the tool ran (src/mcp/index.ts: unknown_tool, invalid_arguments).
 */
import { z } from 'zod';
import { argKeys, argsPreview, ARGS_PREVIEW_MAX, schemaIssues } from '../../src/mcp/usage';
import { defineTool, ToolError } from '../../src/mcp/registry';
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, LEGACY_VERSION, type Keys } from './helpers';

describe('argsPreview / argKeys / schemaIssues', () => {
  test('strings cut at 80 chars, arrays at 5 items, depth 3, secret-like keys redacted, total capped', () => {
    const p = JSON.parse(argsPreview({ query: 'x'.repeat(200), hosts: ['a', 'b', 'c', 'd', 'e', 'f', 'g'], password: 'hunter2', nested: { a: { b: { c: 1 } } } }));
    expect(p.query).toBe(`${'x'.repeat(80)}…(+120 chars)`);
    expect(p.hosts).toEqual(['a', 'b', 'c', 'd', 'e', '…(+2 more)']);
    expect(p.password).toBe('[redacted]');
    expect(p.nested).toEqual({ a: { b: '{1 keys}' } });
    const big: Record<string, string> = {};
    for (let i = 0; i < 50; i++) big[`k${i}`] = 'y'.repeat(79);
    const s = argsPreview(big);
    expect(s.length).toBeLessThanOrEqual(ARGS_PREVIEW_MAX);
    expect(s.endsWith('…')).toBe(true);
  });

  test('argKeys: sorted names only; schemaIssues: path and message, null when valid', () => {
    expect(argKeys({ zeta: 1, alpha: 'secret text' })).toEqual(['alpha', 'zeta']);
    expect(argKeys(null)).toEqual([]);
    expect(argKeys({ 'host name with spaces': 1, ok_name: 2 })).toEqual(['[other name]', 'ok_name']);
    expect(JSON.parse(argsPreview({ mfa_seed: 'JBSWY3DP', 'free text key': 'v' }))).toEqual({ mfa_seed: '[redacted]', '[other name]': 'v' });
    const schema = z.object({ incident: z.string(), limit: z.number().optional() }).strict();
    expect(schemaIssues(schema, { incident: 'x' })).toBeNull();
    const issues = schemaIssues(schema, { incident: 42, hostname: 'h' });
    expect(issues).not.toBeNull();
    expect(issues!.join('\n')).toContain('incident:');
  });
});

describe('the registry and the endpoint record every call for the usage page', () => {
  let keys: Keys;
  let token: string;
  const warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
  jest.spyOn(console, 'log').mockImplementation(() => undefined);
  jest.spyOn(console, 'error').mockImplementation(() => undefined);
  beforeAll(async () => {
    keys = await startJwks();
    token = await mint(keys.rsa);
  });
  afterAll(() => new Promise<void>(r => keys.server.close(() => r())));
  beforeEach(() => warnSpy.mockClear());

  const echo = defineTool({
    name: 'echo_thing', title: 'Echo', description: 'test', input: z.object({ text: z.string(), n: z.number().optional() }), readOnly: true, role: 'user',
    handler: async (_ctx, args) => {
      if (args.text === 'fail') throw new ToolError('not_found', `no thing ${args.text}`);
      return { ok: true };
    },
  });
  const call = (deps: any, name: string, args: unknown) => {
    const { app } = makeApp(baseEnv(keys), deps, [echo]);
    return post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name, arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  };

  const settle = () => new Promise(r => setImmediate(r));

  test('ok call: arg_keys, ms, no args_preview', async () => {
    const audit = jest.fn(async () => undefined);
    const res = await call({ audit }, 'echo_thing', { text: 'hello' });
    await settle();
    expect(rpcBody(res).result.isError).toBeUndefined();
    const d = (audit.mock.calls[0] as any[])[3];
    expect(d).toMatchObject({ tool: 'echo_thing', outcome: 'ok', arg_keys: ['text'] });
    expect(typeof d.ms).toBe('number');
    expect(d.args_preview).toBeUndefined();
  });

  test('failed call: code and a truncated args_preview', async () => {
    const audit = jest.fn(async () => undefined);
    await call({ audit }, 'echo_thing', { text: 'fail' });
    await settle();
    const d = (audit.mock.calls[0] as any[])[3];
    expect(d).toMatchObject({ tool: 'echo_thing', outcome: 'error', code: 'not_found', args_preview: '{"text":"fail"}' });
  });

  test('a store that never answers or rejects neither delays nor fails the call', async () => {
    const hang = jest.fn(() => new Promise<void>(() => undefined));
    const res = await call({ audit: hang }, 'echo_thing', { text: 'hello' });
    expect(rpcBody(res).result.content[0].text).toContain('"ok":true');
    const reject = jest.fn(async () => { throw new Error('disk full'); });
    const res2 = await call({ audit: reject }, 'echo_thing', { text: 'hello' });
    expect(rpcBody(res2).result.content[0].text).toContain('"ok":true');
    await new Promise(r => setImmediate(r));
    expect(warnSpy.mock.calls.flat().join('\n')).toContain('audit entry for tool echo_thing could not be written: disk full');
  });

  test('arguments the schema refuses: audited as invalid_arguments with the issues (the tool never ran)', async () => {
    const audit = jest.fn(async () => undefined);
    const res = await call({ audit }, 'echo_thing', { text: 5 });
    expect(rpcBody(res).result.isError).toBe(true);
    await new Promise(r => setImmediate(r));
    expect(audit).toHaveBeenCalledTimes(1);
    const d = (audit.mock.calls[0] as any[])[3];
    expect(d).toMatchObject({ tool: 'echo_thing', outcome: 'error', code: 'invalid_arguments', arg_keys: ['text'], args_preview: '{"text":5}' });
    expect(d.issues[0]).toMatch(/^text: /);
  });

  test('a tool name the server does not have: audited as unknown_tool', async () => {
    const audit = jest.fn(async () => undefined);
    await call({ audit }, 'made_up_tool', { q: 'x' });
    await new Promise(r => setImmediate(r));
    const d = (audit.mock.calls[0] as any[])[3];
    expect(d).toMatchObject({ tool: 'made_up_tool', outcome: 'error', code: 'unknown_tool', args_preview: '{"q":"x"}' });
  });

  test('a free-text tool name is not stored as written; a notification (no id) is not audited', async () => {
    const audit = jest.fn(async () => undefined);
    await call({ audit }, 'look up host secret-box please', {});
    await settle();
    expect((audit.mock.calls[0] as any[])[3]).toMatchObject({ tool: '[other name]', code: 'unknown_tool' });
    audit.mockClear();
    const { app } = makeApp(baseEnv(keys), { audit }, [echo]);
    await post(app, { jsonrpc: '2.0', method: 'tools/call', params: { name: 'nope', arguments: {} } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
    await settle();
    expect(audit).not.toHaveBeenCalled();
  });
});
