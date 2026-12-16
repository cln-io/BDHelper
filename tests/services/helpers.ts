/** Shared bits of the service-layer tests. Invented users only. */
import type { DashboardUser } from '../../src/dashboard/authentik.js';
import { ServiceError, mcpActor, type Actor } from '../../src/services/actor.js';

export function user(username: string, groups: string[] = []): DashboardUser {
  return { username, name: `${username} name`, email: `${username}@example.com`, groups, uid: `uid-${username}` };
}

export const mcp = (username: string, groups: string[] = ['edr-users']): Actor => mcpActor(user(username, groups));
export const dash = (username: string, groups: string[] = ['edr-users']): Actor => ({ user: user(username, groups), via: 'dashboard' });
export const direct: Actor = { user: null, via: 'dashboard', ip: '127.0.0.1' };

/** The ServiceError a call rejects with (fails the test when it resolves or throws something else). */
export async function serviceError(p: Promise<unknown>): Promise<ServiceError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof ServiceError) return e;
    throw e;
  }
  throw new Error('expected a ServiceError, the call succeeded');
}

const ENV_KEYS = ['DASHBOARD_REQUIRE_AUTH', 'DASHBOARD_USER_GROUP', 'DASHBOARD_ADMIN_GROUP', 'JOB_LOG', 'LOG_LEVEL'];

/** DASHBOARD_USER_GROUP=edr-users, DASHBOARD_ADMIN_GROUP=edr-admins for the test; restores the environment after. */
export function groupEnv(): void {
  const saved: Record<string, string | undefined> = {};
  beforeEach(() => {
    for (const k of ENV_KEYS) saved[k] = process.env[k];
    for (const k of ENV_KEYS) delete process.env[k];
    process.env.DASHBOARD_USER_GROUP = 'edr-users';
    process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins';
  });
  afterEach(() => {
    for (const k of ENV_KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  });
}
