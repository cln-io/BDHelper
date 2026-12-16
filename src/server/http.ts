/**
 * Route helpers shared by src/server/routes/*: error envelope, paging, list envelope.
 *
 * Error envelope (errorToResponse): HttpError → its status + `{error, ...details, timestamp}`,
 * QueueValidationError → 400, console login / transport failures → 502/503 `{error, message, code, hint, timestamp}`
 * (consoleFailureResponse), RPCException → 502 `{error:'GravityZone RPC failed', message, exceptionType, code, timestamp}`,
 * anything else → 500 `{error: message, timestamp}`.
 */
import type express from 'express';
import type { PaginationMeta } from '../types/index.js';
import { errorToResponse, knownErrorResponse, type ErrorResponse } from './route-errors.js';

export { HttpError, isRpcError, errorToResponse, knownErrorResponse, consoleFailureResponse } from './route-errors.js';

export const now = (): string => new Date().toISOString();

function send(res: express.Response, r: ErrorResponse): void {
  if (res.headersSent) return;
  for (const [k, v] of Object.entries(r.headers ?? {})) res.setHeader(k, v);
  res.status(r.status).json(r.body);
}

/** Send HttpError → its status, console failure → 502/503, RPC failure → 502, anything else → 500 */
export function sendRouteError(res: express.Response, error: unknown, fallbackMessage: string): void {
  const r = errorToResponse(error, fallbackMessage);
  if (r.status >= 500) console.error(`${fallbackMessage}:`, error);
  send(res, r);
}

/**
 * For hand-written catch blocks: answer a known error (knownErrorResponse: not configured, HttpError, queue
 * validation, console login / transport failure) and return true; false leaves the response to the caller.
 */
export function sendKnownError(res: express.Response, error: unknown): boolean {
  const r = knownErrorResponse(error);
  if (!r) return false;
  send(res, r);
  return true;
}

type AsyncRoute = (req: express.Request, res: express.Response) => Promise<unknown>;

/**
 * Wrap an async handler: awaits it, sends a returned value as JSON (unless the handler
 * already responded), and maps any thrown error through sendRouteError.
 */
export function route(fallbackMessage: string, handler: AsyncRoute): express.RequestHandler {
  return async (req, res) => {
    try {
      const body = await handler(req, res);
      if (body !== undefined && !res.headersSent) res.json(body);
    } catch (error) {
      sendRouteError(res, error, fallbackMessage);
    }
  };
}

export interface Paging {
  page: number;
  per_page: number;
  offset: number;
}

/** page / per_page (alias limit) from the query; per_page clamped to [1, maxPerPage] */
export function paginate(req: express.Request, opts: { defaultPerPage?: number; maxPerPage?: number } = {}): Paging {
  const { defaultPerPage = 30, maxPerPage = 100 } = opts;
  const page = Math.max(parseInt(req.query.page as string) || 1, 1);
  const requested = parseInt((req.query.per_page as string) || (req.query.limit as string) || '') || defaultPerPage;
  const perPage = Math.min(Math.max(requested, 1), maxPerPage);
  return { page, per_page: perPage, offset: (page - 1) * perPage };
}

/** paginate() in the `{page, limit}` form the GravityZone RPCs take */
export function parsePaging(req: express.Request, defaultLimit: number = 30, maxLimit: number = 100): { page: number; limit: number } {
  const p = paginate(req, { defaultPerPage: defaultLimit, maxPerPage: maxLimit });
  return { page: p.page, limit: p.per_page };
}

/** Comma-separated and/or repeated query parameter → trimmed non-empty list (undefined when empty) */
export function queryList(value: unknown): string[] | undefined {
  if (value === undefined || value === null || value === '') return undefined;
  const items = (Array.isArray(value) ? value : [value]).flatMap(v => String(v).split(','));
  const list = items.map(s => s.trim()).filter(Boolean);
  return list.length > 0 ? list : undefined;
}

/** `meta` of every list envelope: page numbers plus ready-made URLs (query normalised to per_page) */
export function buildPaginationMeta(req: express.Request, total: number, page: number, limit: number): PaginationMeta {
  const totalPages = total > 0 ? Math.ceil(total / Math.max(limit, 1)) : 0;
  const previous = page > 1 ? page - 1 : null;
  const next = page < totalPages ? page + 1 : null;

  const baseQuery = new URLSearchParams();
  for (const [k, v] of Object.entries(req.query)) {
    if (k === 'page' || k === 'limit' || k === 'per_page') continue;
    if (Array.isArray(v)) {
      for (const vv of v) baseQuery.append(k, String(vv));
    } else if (v !== undefined) {
      baseQuery.set(k, String(v));
    }
  }

  const buildUrl = (p: number): string => {
    const qp = new URLSearchParams(baseQuery.toString());
    qp.set('page', String(p));
    qp.set('per_page', String(limit));
    const qs = qp.toString();
    return qs ? `${req.path}?${qs}` : req.path;
  };

  return {
    previous,
    next,
    current_page: buildUrl(page),
    previous_page: previous ? buildUrl(previous) : null,
    next_page: next ? buildUrl(next) : null,
    per_page: limit,
    pages: totalPages,
    count: total
  };
}

/** `{meta, filters, data, ...extra}`: the envelope every list route returns */
export function listEnvelope<T>(
  req: express.Request,
  paging: { total: number; page: number; limit: number },
  filters: Record<string, unknown>,
  data: T[],
  extra: Record<string, unknown> = {}
): Record<string, unknown> {
  return { meta: buildPaginationMeta(req, paging.total, paging.page, paging.limit), filters, ...extra, data };
}
