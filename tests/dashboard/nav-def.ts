/**
 * The navbar's navigation definition (NAV, PAGES and navMatch in public/components/edr-navbar.js, between the
 * nav-def:start / nav-def:end markers), evaluated on its own: no DOM in this jest setup.
 */
import fs from 'fs';
import path from 'path';

export interface NavPage {
  id: string; label: string; icon: string; href: string; paths: string[];
  admin?: boolean; hidden?: boolean; count?: string; dot?: boolean; title?: string;
}
/** A NAV entry: a page, or the line break. */
export type NavEntry = NavPage | { break: true };
export interface NavDef {
  NAV: NavEntry[];
  PAGES: NavPage[];
  navMatch: (pathname: string) => NavPage | null;
  source: string;
}

export const NAVBAR_FILE = path.join(__dirname, '../../src/dashboard/public/components/edr-navbar.js');

export function loadNav(): NavDef {
  const source = fs.readFileSync(NAVBAR_FILE, 'utf8');
  const start = source.indexOf('/* nav-def:start');
  const end = source.indexOf('/* nav-def:end */');
  if (start < 0 || end < start) throw new Error('nav-def markers not found in edr-navbar.js');
  const block = source.slice(start, end);
  const def = new Function(block + '\nreturn { NAV: NAV, PAGES: PAGES, navMatch: navMatch };')() as Omit<NavDef, 'source'>;
  return { ...def, source };
}

/** The id of the page a path opens in the navbar, or null. */
export function activeOf(def: NavDef, p: string): string | null {
  const hit = def.navMatch(p);
  return hit ? hit.id : null;
}

/** The page ids of each line of the bar (split at the break), in display order. */
export function navLines(def: NavDef): string[][] {
  const lines: string[][] = [[]];
  for (const e of def.NAV) {
    if ('break' in e) lines.push([]);
    else lines[lines.length - 1].push(e.id);
  }
  return lines;
}
