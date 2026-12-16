import { ClientAdapter } from '../../src/diagnostics/client-adapter.js';
import { Redactor } from '../../src/diagnostics/redact.js';
import { createContext, runStages, StageDef } from '../../src/diagnostics/runner.js';
import { selectStages, ALL_STAGES } from '../../src/diagnostics/stages.js';
import type { Transport } from '../../src/diagnostics/transport.js';

const noTransport: Transport = async () => {
  throw new Error('no network in tests');
};

function ctxFor(redactor = new Redactor()) {
  return createContext({ client: new ClientAdapter({ getBaseUrl: () => 'https://console.example' }), transport: noTransport, redactor });
}

describe('diagnostics stage runner', () => {
  it('records a throwing stage as fail and keeps running the rest', async () => {
    const stages: StageDef[] = [
      { id: 'a', title: 'A', run: async () => ({ status: 'pass', observed: { x: 1 } }) },
      {
        id: 'boom',
        title: 'Boom',
        run: async () => {
          throw new TypeError('kaput');
        },
      },
      { id: 'c', title: 'C', run: async () => ({ status: 'skip', hint: 'not requested' }) },
      { id: 'd', title: 'D', run: async () => ({ status: 'pass' }) },
    ];
    const { summary, stages: out } = await runStages(stages, ctxFor());
    expect(out.map((s) => s.id)).toEqual(['a', 'boom', 'c', 'd']);
    expect(out[1].status).toBe('fail');
    expect(out[1].error).toBe('TypeError: kaput');
    expect(summary).toEqual({ pass: 2, fail: 1, skip: 1, failed: ['boom'] });
    for (const s of out) expect(typeof s.ms).toBe('number');
  });

  it('times out a hanging stage and continues', async () => {
    const stages: StageDef[] = [
      { id: 'hang', title: 'Hang', timeoutMs: 50, run: () => new Promise(() => undefined) },
      { id: 'after', title: 'After', run: async () => ({ status: 'pass' }) },
    ];
    const { stages: out } = await runStages(stages, ctxFor());
    expect(out[0].status).toBe('fail');
    expect(out[0].error).toMatch(/timed out after 50 ms/);
    expect(out[1].status).toBe('pass');
  });

  it('redacts secrets registered during the run from the final report', async () => {
    const redactor = new Redactor();
    const stages: StageDef[] = [
      {
        id: 'leaky',
        title: 'Leaky',
        run: async (ctx) => {
          ctx.redactor.addSecret('supersecretcookie');
          return { status: 'pass', observed: { echo: 'value=supersecretcookie', csrfToken: 'abcdef0123' } };
        },
      },
    ];
    const res = await runStages(stages, ctxFor(redactor));
    const s = JSON.stringify(res);
    expect(s).not.toContain('supersecretcookie');
    expect(s).not.toContain('abcdef0123');
  });

  it('real stages fail cleanly (not throw) when the network is down', async () => {
    const defs = selectStages({ only: 'product_info,captcha,auth_key,session_probe' });
    const { summary, stages } = await runStages(defs, ctxFor());
    expect(summary.fail).toBe(4);
    expect(stages[0].observed.rpc).toMatchObject({ kind: 'transport_error' });
    expect(stages[0].hint).toMatch(/network\/TLS/);
  });

  it('selectStages honours only/skip', () => {
    expect(selectStages({ only: 'login,captcha' }).map((s) => s.id)).toEqual(['captcha', 'login']);
    expect(selectStages({ skip: 'ws_handshake' }).length).toBe(ALL_STAGES.length - 1);
  });
});
