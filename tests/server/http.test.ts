/**
 * Route helpers: route() error envelope, paginate(), buildPaginationMeta().
 */
import express from 'express';
import request from 'supertest';
import { buildPaginationMeta, HttpError, paginate, parsePaging, queryList, route } from '../../src/server/http.js';

function app(handler: Parameters<typeof route>[1]) {
  const a = express();
  a.get('/x', route('Failed to do x', handler));
  return a;
}

describe('route()', () => {
  it('sends a returned value as JSON', async () => {
    const res = await request(app(async () => ({ ok: true }))).get('/x');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ok: true });
  });

  it('maps HttpError, RPCException and unknown errors to the shared envelope', async () => {
    const http = await request(app(async () => { throw new HttpError(404, 'nope', { candidates: [] }); })).get('/x');
    expect(http.status).toBe(404);
    expect(http.body).toEqual({ error: 'nope', candidates: [], timestamp: expect.any(String) });

    const rpcErr = Object.assign(new Error('denied'), { name: 'RPCException', code: 5, exceptionType: 'Auth' });
    const rpc = await request(app(async () => { throw rpcErr; })).get('/x');
    expect(rpc.status).toBe(502);
    expect(rpc.body).toMatchObject({ error: 'GravityZone RPC failed', message: 'denied', code: 5, exceptionType: 'Auth' });

    jest.spyOn(console, 'error').mockImplementation(() => undefined);
    const other = await request(app(async () => { throw new Error('boom'); })).get('/x');
    expect(other.status).toBe(500);
    expect(other.body).toEqual({ error: 'boom', timestamp: expect.any(String) });
  });

  it('does not send twice when the handler already responded', async () => {
    const res = await request(app(async (_req, r) => { r.status(201).json({ a: 1 }); return { b: 2 }; })).get('/x');
    expect(res.status).toBe(201);
    expect(res.body).toEqual({ a: 1 });
  });
});

describe('paging', () => {
  const req = (query: Record<string, unknown>, path = '/api/x') => ({ query, path }) as unknown as express.Request;

  it('paginate clamps per_page and accepts limit as alias', () => {
    expect(paginate(req({}))).toEqual({ page: 1, per_page: 30, offset: 0 });
    expect(paginate(req({ page: '3', per_page: '500' }), { maxPerPage: 100 })).toEqual({ page: 3, per_page: 100, offset: 200 });
    expect(paginate(req({ limit: '10', page: '0' }))).toEqual({ page: 1, per_page: 10, offset: 0 });
    expect(parsePaging(req({ per_page: '0' }), 50)).toEqual({ page: 1, limit: 50 });
  });

  it('buildPaginationMeta keeps filters and normalises to per_page', () => {
    const meta = buildPaginationMeta(req({ status: 'open', limit: '10', page: '2' }), 25, 2, 10);
    expect(meta).toEqual({
      previous: 1, next: 3, per_page: 10, pages: 3, count: 25,
      current_page: '/api/x?status=open&page=2&per_page=10',
      previous_page: '/api/x?status=open&page=1&per_page=10',
      next_page: '/api/x?status=open&page=3&per_page=10',
    });
    expect(buildPaginationMeta(req({}), 0, 1, 30)).toMatchObject({ pages: 0, next: null, previous: null });
  });

  it('queryList splits commas and repeats', () => {
    expect(queryList(['a,b', ' c '])).toEqual(['a', 'b', 'c']);
    expect(queryList('')).toBeUndefined();
  });
});
