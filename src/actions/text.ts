/**
 * Text that goes into the console from an assistant, and console text that goes back to an assistant.
 *
 * Hidden characters are the risk: a person approving a note must see every character the console will store, and a
 * later assistant reading that note must not get instructions the person never saw. Hidden = every format character
 * (\p{Cf}: zero-width, bidirectional controls, the BOM, the Unicode TAG characters U+E0000-E007F that can spell
 * invisible ASCII, interlinear annotation U+FFF9-FFFB, deprecated format U+206A-206F...), private-use (\p{Co}) and
 * unassigned (\p{Cn}) code points, the variation selectors (U+180B-180F, U+FE00-FE0F, U+E0100-E01EF), and the characters that
 * render as nothing or as blank space while being letters (soft hyphen U+00AD, U+034F, the Hangul fillers U+115F /
 * U+1160 / U+3164 / U+FFA0, U+2800 braille blank), plus C0 / C1 control characters other than tab and line ends and
 * the line / paragraph separators U+2028 / U+2029.
 *
 * Write side (proposals): hiddenCharacters() names the problem and the propose tools REFUSE the text (smuggling
 * cannot succeed by being stripped into something else); cleanText() then normalises what is left.
 * Read side (console text shown to a model): stripHidden() removes them silently, because people write console notes
 * and a pasted payload must not reach the model either.
 */

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/u;
// \p{Cf} \p{Co} \p{Cn}, variation selectors, blank-rendering letters / marks, line / paragraph separators
const HIDDEN_CLASS = '\\p{Cf}\\p{Co}\\p{Cn}\\u{180B}-\\u{180F}\\u{FE00}-\\u{FE0F}\\u{E0100}-\\u{E01EF}\\u00AD\\u034F\\u115F\\u1160\\u3164\\uFFA0\\u2800\\u2028\\u2029';
// U+034F is a combining mark: listed on purpose, as a character of its own
// eslint-disable-next-line no-misleading-character-class
const HIDDEN_ONE = new RegExp(`[${HIDDEN_CLASS}]`, 'u');
// eslint-disable-next-line no-misleading-character-class
const HIDDEN_ALL = new RegExp(`[${HIDDEN_CLASS}]`, 'gu');
// eslint-disable-next-line no-control-regex
const CONTROL_ALL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/gu;
/** Space separators other than the plain space (NBSP, narrow NBSP, figure space, ideographic space...). */
const ODD_SPACE = /[^\S\r\n\t ]/gu;

const hex = (c: string): string => `U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`;

/**
 * Why this text cannot be proposed (hidden or control characters, named by code point, never quoting the text), or
 * null when it is clean. Tab, \n and \r are allowed.
 */
export function hiddenCharacters(raw: string): string | null {
  if (!HIDDEN_ONE.test(raw) && !CONTROL.test(raw)) return null;
  const found = new Set<string>();
  for (const ch of raw) {
    if (HIDDEN_ONE.test(ch) || CONTROL.test(ch)) found.add(hex(ch));
    if (found.size >= 5) break;
  }
  return `it contains invisible, formatting or control characters (${[...found].join(', ')}${found.size >= 5 ? ', ...' : ''}), which a person approving it could not see`;
}

/** Removes every hidden and control character (tab and line ends kept). */
export function stripHidden(raw: string): string {
  return raw.replace(HIDDEN_ALL, '').replace(CONTROL_ALL, '');
}

/** Hidden and control characters shown as <U+XXXX> (for a page that must display console data as it is). */
export function visibleText(raw: string): string {
  return raw.replace(HIDDEN_ALL, c => `<${hex(c)}>`).replace(CONTROL_ALL, c => `<${hex(c)}>`);
}

/** Length in code points (what a person counts; a surrogate pair is one). */
export function codePointLength(s: string): number {
  // Every code point above U+FFFF is a surrogate pair: count the high halves once
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) i++;
    }
    n++;
  }
  return n;
}

/** The first `max` code points (never half a surrogate pair). */
export function sliceCodePoints(s: string, max: number): string {
  if (s.length <= max) return s;
  return Array.from(s).slice(0, max).join('');
}

/**
 * Multi-line text: \r\n and \r → \n, odd spaces (NBSP...) → space, hidden and control characters removed (tabs
 * kept), trailing blanks removed, lines that are blank collapsed to at most one empty line, trimmed.
 */
export function cleanText(raw: string): string {
  return stripHidden(raw.replace(/\r\n?/g, '\n'))
    .replace(ODD_SPACE, ' ')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/** One line: every whitespace run (newlines included) becomes one space, then cleanText, then capped (code points). */
export function cleanLine(raw: string, max: number): string {
  const v = cleanText(raw.replace(/\s+/gu, ' ')).replace(/ {2,}/g, ' ');
  return codePointLength(v) > max ? `${sliceCodePoints(v, max - 1)}…` : v;
}
