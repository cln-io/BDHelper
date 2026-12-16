/** Service-layer basics: actor names, roles (same rules as the dashboard middleware), error bodies, via. */
import { actorIsAdmin, actorName, rateKey, requireAdminRole, requireUserRole, serviceErrorBody, ServiceError, withVia } from '../../src/services/actor.js';
import { direct, groupEnv, mcp, serviceError } from './helpers.js';

describe('service actor', () => {
  groupEnv();

  it('names, rate keys and via', () => {
    expect(actorName(null)).toBe('anonymous');
    expect(rateKey(mcp('alice'))).toBe('u:alice');
    expect(rateKey(direct)).toBe('ip:127.0.0.1');
    expect(withVia(mcp('alice'))).toEqual({ via: 'mcp' });
    expect(withVia(direct, { a: 1 })).toEqual({ a: 1, via: 'dashboard' });
  });

  it('roles: direct dashboard access is admin (legacy rule); MCP users need the groups', async () => {
    expect(actorIsAdmin(direct)).toBe(true);
    expect(actorIsAdmin(mcp('alice'))).toBe(false);
    expect(actorIsAdmin(mcp('root', ['edr-admins']))).toBe(true);
    expect(() => requireUserRole(mcp('root', ['edr-admins']))).not.toThrow(); // admins pass the user group
    expect((await serviceError(Promise.resolve().then(() => requireUserRole(mcp('x', ['other']))))).httpStatus).toBe(403);
    expect(() => requireAdminRole(mcp('alice'))).toThrow(ServiceError);
  });

  it('error bodies keep the dashboard shape: code only where the route had one, details after it', () => {
    expect(serviceErrorBody(new ServiceError('not_found', 404, 'Request not found', { codeInBody: false }))).toEqual({ error: 'Request not found' });
    expect(serviceErrorBody(new ServiceError('validation_failed', 400, 'Validation failed', { fields: { hostId: 'x' } }))).toEqual({ error: 'Validation failed', code: 'validation_failed', fields: { hostId: 'x' } });
    const e = new ServiceError('rate_limited', 429, 'slow down', { retryAfterSec: 3, details: { a: 1 } });
    expect(e.retryable).toBe(true);
    expect(serviceErrorBody(e)).toEqual({ error: 'slow down', code: 'rate_limited', a: 1 });
    expect(new ServiceError('not_supported', 501, 'no').retryable).toBe(false);
  });
});
