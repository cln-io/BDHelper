/** Shared fakes for the /setup tests: a scripted console transport and a mock throwaway client. */
import crypto from 'crypto';
import { RPCException } from '../../src/types/index.js';
import type { RawRequest, RawResponse, Transport } from '../../src/diagnostics/transport.js';
import type { ConsoleClient as SetupClient, DiagDeps, DiagTlsPeer } from '../../src/diagnose/runner.js';
import type { BitdefenderConfig } from '../../src/types/index.js';
import type { LoginTrace } from '../../src/client/edr-client.js';

export const PEM = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ type: 'spki', format: 'pem' }).toString();
export const CSRF = 'c'.repeat(40);
export const SESS = 'sess-0123456789abcdef';
export const SEED = 'JBSWY3DPEHPK3PXPJBSWY3DP';
export const PASSWORD = 'Correct-Horse-Battery!';

export function rpc(result: unknown): RawResponse {
  return { status: 200, headers: { 'content-type': 'text/javascript' }, bodyText: JSON.stringify({ type: 'rpc', tid: 1, result }) };
}

/** Console that answers GET / and the anonymous getProductInfo / getAuthenticationKey. */
export function consoleTransport(seen: RawRequest[] = []): Transport {
  return async req => {
    seen.push(req);
    if (req.method === 'GET') return { status: 200, headers: { date: new Date().toUTCString(), 'content-type': 'text/html' }, bodyText: '<html></html>' };
    const body = JSON.parse(req.body ?? '{}') as { method: string };
    if (body.method === 'getProductInfo') return rpc({ microservicesUrl: 'https://wbs.example.test/', productType: 1 });
    if (body.method === 'getSsoDomain') return rpc(null);   // no SSO front: the password step stays on the console host
    if (body.method === 'getAuthenticationKey') return rpc(PEM);
    // SSO host zone lookup (2fa_login HAR #64): one zone, the console, not locked
    if (body.method === 'getAvailabilityZones') return rpc([{ metadataUrl: '', type: 0, name: 'GravityZone Private Cloud Deployment 1', url: 'https://gz.example.test/', failedLoginAttemptsExceeded: false }]);
    return rpc(null);
  };
}

export type LoginScript = 'ok_2fa' | 'ok_no_2fa' | 'bad_password' | 'bad_totp' | 'hang' | 'null_result';

/** Mimics EDRClient.performLogin's observable behaviour (generateCurrentTOTP only on code 9). */
export class MockClient implements SetupClient {
  configs: BitdefenderConfig[] = [];
  disposed = false;
  totps: string[] = [];
  private cookies: Record<string, string> = { lang: 'en_US' };
  private csrf: string | null = null;
  constructor(public script: LoginScript, public config: BitdefenderConfig, public devices = 42) {}

  generateCurrentTOTP(): string {
    return '123456';
  }

  async authenticate(): Promise<unknown> {
    if (this.script === 'hang') return new Promise(() => undefined);
    if (this.script === 'null_result') {
      throw new Error('Authentication failed: Login response did not contain a csrfToken (SecurityManager.authenticate result: null; HTTP 200; PHPSESSID carried: yes; key sha256:abcd1234; encrypted credentials)');
    }
    if (this.script === 'bad_password') {
      throw new RPCException({ type: 'exception', code: 1, exceptionType: 'Exceptions\\InvalidCredentials', message: `Invalid user or password for ${this.config.username}` }, 'SecurityManager.authenticate');
    }
    if (this.script !== 'ok_no_2fa') {
      this.totps.push(this.generateCurrentTOTP());
      if (this.script === 'bad_totp') {
        throw new RPCException({ type: 'exception', code: 3, exceptionType: 'Exceptions\\InvalidTwoFactorCode', message: 'Invalid code' }, 'SecurityManager.submitTwoFactorCode');
      }
    }
    this.cookies = { lang: 'en_US', PHPSESSID: SESS, deviceId: 'd'.repeat(48) };
    this.csrf = CSRF;
    return { csrfToken: CSRF };
  }

  async makeAuthenticatedRequest(_s: string, _a: string, method: string): Promise<{ result?: unknown }> {
    if (method === 'getUserInfo') return { result: { userName: this.config.username, email: 'svc@example.test', role: 1, csrfToken: CSRF, profile: { sessionTimeout: 1440 } } };
    return { result: null };
  }

  async makeModelRequest(_s: string, action: string, method: string): Promise<{ result?: unknown }> {
    if (method === 'getRoot') return { result: { _id: 'r'.repeat(24), name: 'ACME Corp', company: { name: 'Parent' } } };
    if (action === 'ProtectedEntitiesEPS' && method === 'readRecordsNirvana') return { result: { total: this.devices, data: this.devices ? [{ name: 'PC-001' }] : [] } };
    return { result: null };
  }

  getSessionCookies(): Record<string, string> {
    return { ...this.cookies };
  }

  getLoginTrace(): LoginTrace | null {
    if (this.script !== 'null_result') return null;
    return {
      mode: this.config.plaintextLogin ? 'plaintext' : 'encrypted', keyFingerprint: 'abcd1234', sessionCookieCarried: true,
      steps: [
        { rpc: 'SecurityManager.getAuthenticationKey', httpStatus: 200, sessionIdSent: '11111111', sessionIdSet: null, resultType: 'string', resultKeys: null, resultExcerpt: '<PEM len=272>' },
        { rpc: 'SecurityManager.authenticate', httpStatus: 200, sessionIdSent: '11111111', sessionIdSet: null, resultType: 'null', resultKeys: null, resultExcerpt: 'null' },
      ],
    };
  }

  getSessionInfo(): { csrfToken: string | null } {
    return { csrfToken: this.csrf };
  }

  dispose(): void {
    this.disposed = true;
    this.cookies = {};
    this.csrf = null;
  }
}

/** Factory that records every client it creates. */
export function mockFactory(script: LoginScript, created: MockClient[] = []) {
  return (config: BitdefenderConfig): SetupClient => {
    const c = new MockClient(script, config);
    created.push(c);
    return c;
  };
}

export const GOOD_PEER: DiagTlsPeer = {
  authorized: true, authorizationError: null, hostnameError: null, protocol: 'TLSv1.3',
  subjectCN: 'console.example.test', issuer: 'Example CA', validTo: new Date(Date.now() + 200 * 86_400_000).toUTCString(), altNames: 2,
};

/** Network primitives that all succeed (override per test). */
export function netDeps(over: Partial<DiagDeps> = {}): Partial<DiagDeps> {
  return {
    lookup: async () => [{ address: '192.0.2.10', family: 4 }],
    tcpConnect: async () => undefined,
    tlsProbe: async () => ({ ...GOOD_PEER }),
    env: {},
    ...over,
  };
}
