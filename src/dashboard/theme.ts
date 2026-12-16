/**
 * Dashboard visual theme (ops setting, no UI toggle): DASHBOARD_THEME =
 * `gravityzone` (default, the console's palette and type) | `brick` (the
 * original muted brick-red look). GET /dashboard/theme.css serves
 * public/theme-<name>.css on top of style.css.
 */
export const DASHBOARD_THEMES = ['gravityzone', 'brick'] as const;
export type DashboardTheme = typeof DASHBOARD_THEMES[number];
export const DEFAULT_THEME: DashboardTheme = 'gravityzone';

/** Unknown or empty values fall back to the default theme. */
export function resolveTheme(value?: string | null): DashboardTheme {
  const v = (value ?? '').trim().toLowerCase();
  return (DASHBOARD_THEMES as readonly string[]).includes(v) ? (v as DashboardTheme) : DEFAULT_THEME;
}

/** Explicit option wins, else DASHBOARD_THEME (read per call so a restart is the only "switch"). */
export function readTheme(explicit?: string): DashboardTheme {
  return resolveTheme(explicit ?? process.env.DASHBOARD_THEME);
}
