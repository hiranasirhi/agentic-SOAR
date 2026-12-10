import { describe, expect, it } from 'vitest';
import { api, ApiError } from '../src/lib/api.js';
import { mockApi, reply } from './fetch.js';

describe('api()', () => {
  it('sends writes as JSON with the CSRF header, same-origin', async () => {
    const calls = mockApi({ 'POST /api/login': { ok: true } });
    await api('/login', { username: 'a' });
    expect(calls[0]).toMatchObject({ method: 'POST', path: '/api/login', credentials: 'same-origin', body: { username: 'a' } });
    expect(calls[0].headers['X-Protego']).toBe('1');
    expect(calls[0].headers['Content-Type']).toBe('application/json');
  });

  it('reads without a body or header', async () => {
    const calls = mockApi({ 'GET /api/session': { user: null } });
    expect(await api('/session')).toEqual({ user: null });
    expect(calls[0].method).toBe('GET');
    expect(calls[0].headers['X-Protego']).toBeUndefined();
  });

  it('turns server errors into ApiError with status and message', async () => {
    mockApi({ 'POST /api/login': reply(401, { detail: 'Wrong user name or password.' }) });
    const e = await api('/login', {}).catch(x => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(e.status).toBe(401);
    expect(e.message).toBe('Wrong user name or password.');
  });

  it('joins validation errors', async () => {
    mockApi({ 'POST /api/register': reply(422, { detail: [{ msg: 'too short' }, { msg: 'bad email' }] }) });
    expect((await api('/register', {}).catch(x => x)).message).toBe('too short; bad email');
  });

  it('reports a network failure as status 0', async () => {
    mockApi({ 'GET /api/session': new TypeError('Failed to fetch') });
    const e = await api('/session').catch(x => x);
    expect(e.status).toBe(0);
    expect(e.message).toMatch(/cannot be reached/);
  });
});
