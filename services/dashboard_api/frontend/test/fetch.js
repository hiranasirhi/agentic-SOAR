import { vi } from 'vitest';

/** A non-200 answer for mockApi. */
export const reply = (status, body = {}) => ({ __reply: true, status, body });

/** Stub fetch with a route table: { 'GET /api/session': body | reply(...) | (req) => ... }.
 *  Unlisted GETs answer {}; unlisted POSTs answer 404. Returns the call log. */
export function mockApi(routes = {}) {
  const calls = [];
  const fetch = vi.fn(async (url, opt = {}) => {
    const method = opt.method ?? 'GET', path = String(url).split('?')[0];
    const req = { method, url: String(url), path, headers: opt.headers ?? {}, credentials: opt.credentials,
      body: opt.body ? JSON.parse(opt.body) : undefined };
    calls.push(req);
    let a = routes[`${method} ${path}`];
    if (typeof a === 'function') a = a(req);
    if (a instanceof Error) throw a;
    if (a === undefined) a = method === 'GET' ? {} : reply(404, { detail: 'not found' });
    const { status, body } = a?.__reply ? a : { status: 200, body: a };
    return { ok: status < 400, status, json: async () => body };
  });
  vi.stubGlobal('fetch', fetch);
  return calls;
}
