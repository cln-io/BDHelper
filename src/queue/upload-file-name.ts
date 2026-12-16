/**
 * Upload file names go to the console as a multipart field name / filename and from there to the endpoint,
 * where the console joins them onto the destination folder. A name with a path separator, `..`, a drive
 * colon, control characters or a reserved device name could land outside that folder: reject it up front.
 */
const RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

/** null when the name is a plain file name; otherwise why it is refused. */
export function uploadFileNameProblem(name: unknown): string | null {
  if (typeof name !== 'string' || name.length === 0) return 'fileName is required';
  if (name.length > 255) return 'fileName is longer than 255 characters';
  if (name !== name.trim()) return 'fileName must not start or end with whitespace';
  if (/[\u0000-\u001f\u007f]/.test(name)) return 'fileName contains control characters';
  if (/[\\/]/.test(name)) return 'fileName must be a plain file name without path separators (set the folder with destinationPath)';
  if (/[:*?"<>|]/.test(name)) return 'fileName contains a character that is not allowed in file names (: * ? " < > |)';
  if (name === '.' || name === '..' || name.includes('..')) return 'fileName must not contain ".."';
  if (name.endsWith('.')) return 'fileName must not end with a dot';
  if (RESERVED.test(name)) return 'fileName is a reserved device name';
  return null;
}
