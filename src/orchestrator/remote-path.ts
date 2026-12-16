/**
 * Remote path helpers shared by the REST routes, the queue, the dashboard and the orchestrator.
 * Dependency-free so every layer can import it.
 */

/**
 * Accept paths pasted with surrounding quotes ("C:\x\y.docx" or '/home/u/x', as Explorer's
 * "Copy as path" produces): trim surrounding whitespace, then strip exactly ONE pair of
 * matching surrounding double or single quotes. Nothing else is changed; unbalanced or
 * inner quotes stay and are rejected by the strict path allowlist afterwards.
 */
export function normalizeRemotePath<T>(input: T): T {
  if (typeof input !== 'string') return input;
  const t = input.trim();
  if (t.length >= 2) {
    const first = t[0];
    if ((first === '"' || first === "'") && t[t.length - 1] === first) return t.slice(1, -1) as T;
  }
  return t as T;
}
