/**
 * Build step (npm run build, after tsc): copies the API docs assets (the three viewer bundles from
 * node_modules and the page script/styles from src/server/api-docs-public) to dist/api-docs/assets,
 * plus the viewers' licence files. The Docker image ships only dist/ and production node_modules, and the
 * viewer packages are devDependencies, so the copy is what the image serves at /api-docs/assets/.
 * The copies carry no `sourceMappingURL` comment: the maps are not shipped (size), and DevTools would request them.
 *
 *   node dist/server/api-docs-build.js
 */
import fs from 'fs';
import path from 'path';
import { DOCS_ASSETS, DOCS_ASSET_DIST_DIR, DOCS_LICENSES, docsAssetPatched, patchDocsAsset } from './api-docs.js';

export function copyDocsAssets(cwd: string = process.cwd(), out: string = path.resolve(cwd, DOCS_ASSET_DIST_DIR)): { files: number; bytes: number } {
  fs.mkdirSync(path.join(out, 'licenses'), { recursive: true });
  let files = 0;
  let bytes = 0;
  const copy = (from: string, to: string) => {
    const src = path.resolve(cwd, from);
    if (!fs.existsSync(src)) throw new Error(`${from} not found (run npm ci first)`);
    fs.copyFileSync(src, to);
    files++;
    bytes += fs.statSync(to).size;
  };
  for (const [name, asset] of Object.entries(DOCS_ASSETS)) {
    const to = path.join(out, name);
    copy(asset.from, to);
    // Replacements, and the source-map comments of third-party bundles whose maps are not shipped
    if (docsAssetPatched(name)) {
      const { text, missing } = patchDocsAsset(name, fs.readFileSync(to, 'utf8'));
      // A bundle upgrade that moved the patched text must not ship a page that calls out
      if (missing.length) throw new Error(`${name}: patch target not found (${missing.join(', ')})`);
      fs.writeFileSync(to, text);
      bytes += fs.statSync(to).size - fs.statSync(path.resolve(cwd, asset.from)).size;
    }
  }
  for (const [name, from] of Object.entries(DOCS_LICENSES)) copy(from, path.join(out, 'licenses', name));
  return { files, bytes };
}

if (process.argv[1] && path.basename(process.argv[1]) === 'api-docs-build.js') {
  try {
    const { files, bytes } = copyDocsAssets();
    console.log(`[api-docs] copied ${files} files (${(bytes / 1048576).toFixed(1)} MiB) to ${DOCS_ASSET_DIST_DIR}`);
  } catch (e) {
    console.error(`[api-docs] asset copy failed: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
}
