/**
 * Dashboard submit handler: a 503 remote_shell_unavailable shows the server's reason and action on the form,
 * logs the readiness to the browser console and raises the remote-shell banner. Static checks (no DOM in jest).
 */
import fs from 'fs';
import path from 'path';

const app = fs.readFileSync(path.join(__dirname, '../../src/dashboard/public/app.js'), 'utf8');

describe('dashboard submit: remote shell unavailable', () => {
  const start = app.indexOf('function onSubmit(');
  const handler = app.slice(start, app.indexOf('\n  }\n', start));

  it('reads code, action and remoteShell from the 503 body', () => {
    expect(start).toBeGreaterThan(0);
    expect(handler).toMatch(/e\.status === 503 && e\.data && e\.data\.code === 'remote_shell_unavailable'/);
    expect(handler).toMatch(/What to do: ' \+ e\.data\.action/);
  });

  it('logs the readiness to the console and raises the banner', () => {
    expect(handler).toMatch(/console\.warn\('\[dashboard\] file request refused: remote shell unavailable'/);
    expect(handler).toMatch(/reason: rs && rs\.reason/);
    expect(handler).toMatch(/applyRemoteShell\(Object\.assign\(\{\}, rs, \{ enforced: true \}\)\)/);
  });
});
