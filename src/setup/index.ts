/**
 * Interactive setup page: UI at /setup/, admin-only JSON API at /setup/api (see routes.ts).
 * Same security headers and CSP as the dashboard; the page reuses the dashboard's vendored
 * assets, stylesheet, theme and <edr-navbar> from /dashboard/…
 */
import express from 'express';
import fs from 'fs';
import path from 'path';
import { CSP } from '../dashboard/index.js';
import { createSetupApiRouter, type SetupApiOptions } from './routes.js';

export type SetupOptions = SetupApiOptions & { publicDir?: string };

/** tsc does not copy non-TS files: dist builds need dist/setup/public (Dockerfile copies it) or SETUP_PUBLIC_DIR. */
export function resolveSetupPublicDir(explicit?: string): string | null {
  const candidates = [
    explicit,
    process.env.SETUP_PUBLIC_DIR,
    path.resolve(process.cwd(), 'dist/setup/public'),
    path.resolve(process.cwd(), 'src/setup/public'),
  ].filter((c): c is string => typeof c === 'string' && c.length > 0);
  return candidates.find(c => fs.existsSync(path.join(c, 'index.html'))) ?? null;
}

export function registerSetup(app: express.Application, options: SetupOptions = {}): void {
  app.use('/setup', (_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', CSP);
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'DENY');
    next();
  });
  app.use('/setup/api', createSetupApiRouter(options));
  const publicDir = resolveSetupPublicDir(options.publicDir);
  if (publicDir) {
    app.use('/setup', express.static(publicDir, {
      index: 'index.html',
      setHeaders: res => res.setHeader('Cache-Control', 'no-cache'),
    }));
  } else {
    console.warn('[setup] static UI not found (set SETUP_PUBLIC_DIR); API is still available at /setup/api');
  }
  console.log('[setup] interactive setup page at /setup/ (admin only)');
}
