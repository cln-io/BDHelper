/**
 * The product's display name and mark. Technical identifiers (package, image, service, env variables, routes)
 * stay `bdhelper`; this is only what people read. tests/brand.test.ts pins the name in the navbar, the page
 * titles and the OpenAPI title. The logo files (docs/logo/) come from scripts/build-logo.ts.
 *
 * An unofficial tool, not affiliated with Bitdefender: the mark is the project's own "prompt square".
 */
export const BRAND_NAME = 'BitDefender Helper tool';

/** The mark's red (the project's own, not Bitdefender's). */
export const BRAND_MARK_RED = '#d9272e';

/**
 * Brand line for the top of HTML mails: the mark drawn with HTML/CSS only (a red rounded square with a white
 * `>_`), so no image has to be attached or fetched from behind the sign-in proxy, then the name.
 */
export function mailBrandHeaderHtml(): string {
  return `<table role="presentation" style="border-collapse:collapse;margin:0 0 16px"><tr>` +
    `<td style="width:24px;height:24px;background:${BRAND_MARK_RED};border-radius:5px;color:#fff;text-align:center;vertical-align:middle;` +
    `font:bold 12px/24px Consolas,'Courier New',monospace">&gt;_</td>` +
    `<td style="padding-left:8px;vertical-align:middle;font-size:15px;color:#3a3f44"><strong>BitDefender Helper</strong> <span style="color:#6b7178">tool</span></td>` +
    `</tr></table>`;
}
