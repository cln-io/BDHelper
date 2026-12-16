import { uploadFileNameProblem } from '../../src/queue/upload-file-name';

describe('uploadFileNameProblem', () => {
  it('accepts plain file names', () => {
    for (const ok of ['tool.exe', 'report 2026 (final).docx', 'a', 'файл.txt', '.hidden']) expect(uploadFileNameProblem(ok)).toBeNull();
  });
  it('refuses anything that could leave the destination folder or break the request', () => {
    for (const bad of ['..', '../x', '..\\x', 'a/b', 'a\\b', 'C:evil.exe', 'x:stream', 'nul', 'COM1.txt', 'a\r\nb', 'a\u0000b', ' lead', 'trail ', 'dot.', 'q?.txt', 'a"b', '', 'x'.repeat(256), 'a..b']) {
      expect(uploadFileNameProblem(bad)).toEqual(expect.any(String));
    }
    expect(uploadFileNameProblem(undefined)).toMatch(/required/);
  });
});
