/**
 * The product's display name is "BitDefender Helper tool", the same everywhere people read it: the navbar,
 * page titles, the OpenAPI title, the icon and logo files. Technical identifiers stay `bdhelper`.
 */
import fs from 'fs';
import path from 'path';
import { BRAND_NAME, mailBrandHeaderHtml } from '../src/brand.js';
import { buildSwaggerOptions } from '../src/server/swagger-config.js';
import { buildInfo } from '../src/server/build-info.js';
import { DEFAULT_FROM } from '../src/notify/mailer.js';

const ROOT = path.resolve(__dirname, '..');
const read = (p: string): string => fs.readFileSync(path.join(ROOT, p), 'utf8');
const text = (html: string): string => html.replace(/<[^>]+>/g, '');

describe('brand', () => {
  it('is spelled exactly "BitDefender Helper tool"', () => {
    expect(BRAND_NAME).toBe('BitDefender Helper tool');
  });

  it('the navbar shows the mark and the name, and labels the link with the full name', () => {
    const navbar = read('src/dashboard/public/components/edr-navbar.js');
    expect(navbar).toContain(`var BRAND_NAME = '${BRAND_NAME}';`);
    const brand = /'<span class="edr-brand-name">(.*?)<\/span><\/a>'/.exec(navbar);
    expect(brand).not.toBeNull();
    expect(text(brand![1] + '</span>')).toBe(BRAND_NAME);
    expect(navbar).toMatch(/class="navbar-brand[^"]*" title="' \+ BRAND_NAME \+ '" aria-label="' \+ BRAND_NAME \+ '">' \+ BRAND_MARK/);
  });

  it('the OpenAPI title and the page titles carry the name', () => {
    const spec = buildSwaggerOptions({ build: buildInfo(), generatedAt: '2026-01-01T00:00:00Z', generatedBy: 'runtime' }, []);
    const info = (spec.definition as { info: { title: string; description: string } }).info;
    expect(info.title).toBe(`${BRAND_NAME} API`);
    expect(info.description).toContain('not affiliated with Bitdefender');
    expect(read('src/dashboard/public/index.html')).toContain(`<title>${BRAND_NAME}</title>`);
    expect(read('src/setup/public/index.html')).toContain(`<title>Setup · ${BRAND_NAME}</title>`);
    expect(read('src/dashboard/public/signed-in.html')).toContain(`<title>Signed in · ${BRAND_NAME}</title>`);
  });

  it('the icon and the logo files are titled with the name', () => {
    for (const f of ['src/dashboard/public/favicon.svg', 'docs/logo/bdhelper-mark.svg', 'docs/logo/bdhelper-logo-light.svg',
      'docs/logo/bdhelper-logo-dark.svg', 'docs/logo/social-preview.svg']) {
      expect({ f, title: /<title>(.*?)<\/title>/.exec(read(f))?.[1] }).toEqual({ f, title: BRAND_NAME });
    }
  });

  it('mails come from the name by default and open with the brand line', () => {
    expect(DEFAULT_FROM).toBe(`${BRAND_NAME} <bdhelper@localhost>`);
    // the mark drawn as a red square with ">_" (no image), then the name
    expect(text(mailBrandHeaderHtml())).toBe(`&gt;_${BRAND_NAME}`);
  });
});
