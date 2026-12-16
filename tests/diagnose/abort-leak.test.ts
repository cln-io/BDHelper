/** A client hanging up mid-run must not leave an unhandled rejection (the process exits on one). */
import { runConnectivity } from '../../src/diagnose/runner.js';
import { planFromInput, type ConsoleInput } from '../../src/diagnose/plan.js';
import { consoleTransport, mockFactory, netDeps, PASSWORD, SEED } from '../setup/helpers.js';

const input = (over: Partial<ConsoleInput> = {}): ConsoleInput => ({
  baseUrl: 'https://console.example.test', username: 'svc@example.test', password: PASSWORD, mfaSeed: SEED, tlsInsecure: false, wsProbe: true, ...over,
});

const hang = (signal?: AbortSignal) => new Promise<never>((_, reject) => { signal?.addEventListener('abort', () => reject(signal.reason), { once: true }); });

describe('abort during a connectivity run', () => {
  const leaks: unknown[] = [];
  const onLeak = (r: unknown) => { leaks.push(r); };
  beforeAll(() => { process.on('unhandledRejection', onLeak); jest.spyOn(console, 'log').mockImplementation(() => undefined); jest.spyOn(console, 'error').mockImplementation(() => undefined); });
  afterAll(() => { process.off('unhandledRejection', onLeak); jest.restoreAllMocks(); });

  for (const where of ['tcp', 'tls', 'http', 'auth'] as const) {
    it(`client closes while the ${where} step is in flight`, async () => {
      leaks.length = 0;
      const ctl = new AbortController();
      const abortSoon = () => { setTimeout(() => ctl.abort(new Error('client closed the connectivity request')), 20); };
      const over: Record<string, unknown> = {
        tcpConnect: async (o: { signal: AbortSignal }) => { if (where === 'tcp') { abortSoon(); await hang(o.signal); } },
        tlsProbe: async (o: { signal: AbortSignal }) => { if (where === 'tls') { abortSoon(); await hang(o.signal); } return (await netDeps().tlsProbe!(o as any)); },
        transport: async (req: any) => {
          const body = req.method === 'POST' ? JSON.parse(req.body ?? '{}') : {};
          if (where === 'http' && req.method === 'GET') { abortSoon(); await hang(req.signal); }
          if (where === 'auth' && body.method === 'getAuthenticationKey') { abortSoon(); await hang(req.signal); }
          return consoleTransport()(req);
        },
      };
      const r = await runConnectivity(planFromInput(input()), { deps: netDeps({ ...over, clientFactory: mockFactory('ok_2fa', []) } as any), signal: ctl.signal });
      await new Promise(res => setTimeout(res, 100));
      expect(r.steps.some(s => s.status === 'fail' || s.status === 'skipped')).toBe(true);
      expect(leaks).toEqual([]);
    });
  }
});
