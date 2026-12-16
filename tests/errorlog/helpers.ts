import { ErrorLogStore } from '../../src/errorlog/store';
import { ErrorRecorder } from '../../src/errorlog/recorder';

export async function makeLog(limits: Partial<{ maxGroups: number; maxSamples: number; retentionDays: number }> = {}, path = ':memory:') {
  const store = new ErrorLogStore(path, { maxGroups: 100, maxSamples: 3, retentionDays: 90, ...limits });
  await store.ready;
  const logs: string[] = [];
  const recorder = new ErrorRecorder({ flushMs: 5, version: () => ({ version: '9.9.9+abc1234', commit: 'abc1234def' }), log: l => logs.push(l) });
  recorder.attach(store);
  return { store, recorder, logs };
}
