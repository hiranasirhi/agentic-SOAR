import { describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { App } from '../src/main.jsx';
import { AppCtx } from '../src/lib/hooks.js';
import { DecisionCard } from '../src/app/common.jsx';
import Account from '../src/app/Account.jsx';
import { mockApi, reply } from './fetch.js';

const base = { login_required: true, signup: 'approval', local_login: true, oidc: { enabled: false } };
const signedIn = (role, extra = {}) => ({ ...base, user: role, profile: { username: role, display_name: role, role, can_approve: role !== 'viewer', ...extra } });
const MFA_OFF = { enabled: false, required: false, recovery_left: 0 };

async function open(hash, session, routes = {}) {
  location.hash = hash;
  mockApi({ 'GET /api/session': session, 'GET /api/approvals': { approvals: [] }, 'GET /api/users': { users: [], pending: 0 },
    'GET /api/mfa/status': MFA_OFF, 'GET /api/account/sessions': { sessions: [] }, ...routes });
  render(<App />);
  await screen.findAllByText(/./);
}

describe('protected routes', () => {
  it('sends a signed-out visitor to sign-in, remembering the page', async () => {
    await open('#/incidents', { ...base, user: null });
    await waitFor(() => expect(location.hash).toBe('#/signin?next=%23%2Fincidents'));
  });

  it('keeps public pages public', async () => {
    await open('#/signup', { ...base, user: null });
    expect(await screen.findByRole('heading', { name: 'Request access' })).toBeInTheDocument();
    expect(location.hash).toBe('#/signup');
  });

  it('an enrolment-only session can only reach the account page', async () => {
    await open('#/dashboard', signedIn('analyst', { mfa_setup_required: true }));
    await waitFor(() => expect(location.hash).toBe('#/account'));
    expect(await screen.findByText(/Two-step verification is required for your role/)).toBeInTheDocument();
  });

  it('a 401 while polling returns to sign-in', async () => {
    await open('#/account', signedIn('analyst'), { 'GET /api/mfa/status': reply(401, { detail: 'sign in required' }) });
    await waitFor(() => expect(location.hash).toMatch(/^#\/signin\?next=/));
  });
});

describe('role-based navigation', () => {
  it('viewers and analysts do not see administration', async () => {
    for (const role of ['viewer', 'analyst']) {
      await open('#/account', signedIn(role));
      const nav = await screen.findByRole('navigation', { name: 'Dashboard' });
      expect(within(nav).queryByRole('link', { name: /Users/ })).not.toBeInTheDocument();
      expect(within(nav).queryByRole('link', { name: /Audit Log/ })).not.toBeInTheDocument();
      document.body.innerHTML = '';
    }
  });

  it('administrators do', async () => {
    await open('#/account', signedIn('admin'));
    const nav = await screen.findByRole('navigation', { name: 'Dashboard' });
    expect(within(nav).getByRole('link', { name: /Users/ })).toBeInTheDocument();
  });

  it('an admin page typed into the address bar is refused for others', async () => {
    await open('#/users', signedIn('analyst'));
    expect(await screen.findByText('Administrators only')).toBeInTheDocument();
  });
});

// ------------------------------------------------------------------ approvals
const P = {
  approval_id: '8a0c2f1e-0000-4000-8000-000000000001', action_hash: 'f'.repeat(64), severity: 10, source_ip: '203.0.113.85',
  hostname: 'linux-victim', expires_at: new Date(Date.now() + 600000).toISOString(), reason_for_approval: 'severity >= 9',
  ai_analysis_summary: 'SSH brute force', rule_description: 'SSH brute force from 203.0.113.85',
  action_parameters: { actions: [{ agent: 'containment', parameters: { primitives: ['block_ip'], source_ip: '203.0.113.85', target: { name: 'linux-victim', host: '192.0.2.20' } } }] },
};

function withApp(ui, ctx) {
  const value = { toast: vi.fn(), ask: vi.fn(), authLost: vi.fn(), profile: { role: 'analyst', can_approve: true }, ...ctx };
  render(<AppCtx.Provider value={value}>{ui}</AppCtx.Provider>);
  return value;
}

describe('approval card', () => {
  it('shows exactly what will run', () => {
    withApp(<DecisionCard p={P} />);
    expect(screen.getByText('containment')).toBeInTheDocument();
    expect(screen.getAllByText(/203\.0\.113\.85/).length).toBeGreaterThan(0);
  });

  it('people who may not approve get no buttons', () => {
    withApp(<DecisionCard p={P} />, { profile: { role: 'viewer', can_approve: false } });
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
    expect(screen.getByText(/Only analysts and administrators can decide/)).toBeInTheDocument();
  });

  it('approving sends the hash of the action that was shown', async () => {
    const calls = mockApi({ [`POST /api/approvals/${P.approval_id}/approve`]: { status: 'APPROVED', analyst_id: 'ana', workflow: 'resumed' } });
    const ctx = withApp(<DecisionCard p={P} />);
    ctx.ask.mockResolvedValue({ value: 'checked the host', checked: false });
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    expect(await screen.findByText(/Approved by ana/)).toBeInTheDocument();
    expect(calls[0].body).toEqual({ action_hash: P.action_hash, reason: 'checked the host' });
    expect(calls[0].headers['X-Protego']).toBe('1');
  });

  it('cancelling the confirmation sends nothing', async () => {
    const calls = mockApi();
    const ctx = withApp(<DecisionCard p={P} />);
    ctx.ask.mockResolvedValue(null);
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Reject' })); });
    expect(calls).toHaveLength(0);
  });

  it('a conflicting decision is shown, not hidden', async () => {
    mockApi({ [`POST /api/approvals/${P.approval_id}/reject`]: reply(409, { detail: 'This request was already decided (APPROVED).' }) });
    const ctx = withApp(<DecisionCard p={P} />);
    ctx.ask.mockResolvedValue({ value: 'no', checked: true });
    fireEvent.click(screen.getByRole('button', { name: 'Reject' }));
    await waitFor(() => expect(ctx.toast).toHaveBeenCalledWith('This request was already decided (APPROVED).', true));
  });

  it('expired requests cannot be decided', () => {
    withApp(<DecisionCard p={{ ...P, expires_at: new Date(Date.now() - 1000).toISOString() }} />);
    expect(screen.getByRole('button', { name: 'Approve' })).toBeDisabled();
  });
});

// ------------------------------------------------------------------ account security
describe('account page', () => {
  it('enrols MFA: QR code, code check, recovery codes', async () => {
    const codes = Array.from({ length: 10 }, (_, i) => `code${i}-xxxxx`);
    const calls = mockApi({
      'GET /api/mfa/status': MFA_OFF, 'GET /api/account/sessions': { sessions: [] },
      'POST /api/mfa/enroll': { secret: 'JBSWY3DPEHPK3PXPJBSWY3DP', otpauth_uri: 'otpauth://totp/x', qr: 'data:image/svg+xml;base64,PHN2Zy8+' },
      'POST /api/mfa/confirm': req => req.body.code === '123456' ? { recovery_codes: codes } : reply(400, { detail: 'That code is not correct.' }),
    });
    withApp(<Account />, { profile: { role: 'analyst', display_name: 'Ana' }, user: 'ana', session: { user: 'ana' } });
    fireEvent.click(await screen.findByRole('button', { name: /Set up two-step verification/ }));
    expect(await screen.findByAltText(/QR code/)).toHaveAttribute('src', expect.stringMatching(/^data:image\/svg/));
    expect(screen.getByText('JBSW Y3DP EHPK 3PXP JBSW Y3DP')).toBeInTheDocument();

    const input = screen.getByLabelText('Authentication code'), on = screen.getByRole('button', { name: 'Turn on' });
    expect(on).toBeDisabled();
    fireEvent.change(input, { target: { value: '999999' } });
    fireEvent.click(on);
    expect(await screen.findByRole('alert')).toHaveTextContent('That code is not correct.');
    fireEvent.change(input, { target: { value: '123 456' } });
    fireEvent.click(screen.getByRole('button', { name: 'Turn on' }));
    for (const c of codes) expect(await screen.findByText(c)).toBeInTheDocument();
    expect(calls.filter(c => c.path === '/api/mfa/confirm').at(-1).body).toEqual({ code: '123456' });
  });

  it('turning MFA off asks for the password and a code', async () => {
    const calls = mockApi({ 'GET /api/mfa/status': { enabled: true, required: false, recovery_left: 7 }, 'GET /api/account/sessions': { sessions: [] }, 'POST /api/mfa/disable': { ok: true } });
    const ctx = withApp(<Account />, { profile: { role: 'analyst' }, user: 'ana' });
    ctx.ask.mockResolvedValueOnce({ value: 'my password' }).mockResolvedValueOnce({ value: '654 321' });
    fireEvent.click(await screen.findByRole('button', { name: 'Turn off' }));
    await waitFor(() => expect(calls.some(c => c.path === '/api/mfa/disable')).toBe(true));
    expect(calls.find(c => c.path === '/api/mfa/disable').body).toEqual({ password: 'my password', code: '654321' });
  });

  it('required MFA cannot be turned off from the page', async () => {
    mockApi({ 'GET /api/mfa/status': { enabled: true, required: true, recovery_left: 10 }, 'GET /api/account/sessions': { sessions: [] } });
    withApp(<Account />, { profile: { role: 'admin' }, user: 'admin' });
    expect(await screen.findByText(/10 recovery codes left/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Turn off' })).not.toBeInTheDocument();
  });

  it('lists sessions and signs out another one', async () => {
    const calls = mockApi({
      'GET /api/mfa/status': MFA_OFF,
      'GET /api/account/sessions': { sessions: [
        { session_id: 'a', current: true, auth_method: 'mfa', client_ip: '10.0.0.5', last_seen_at: new Date().toISOString() },
        { session_id: 'b', current: false, auth_method: 'pwd', client_ip: '10.0.0.9', user_agent: 'Firefox', last_seen_at: new Date().toISOString() }] },
      'POST /api/account/sessions/revoke': { revoked: 1 },
    });
    withApp(<Account />, { profile: { role: 'analyst' }, user: 'ana' });
    expect(await screen.findByText('This browser')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    await waitFor(() => expect(calls.find(c => c.path === '/api/account/sessions/revoke')?.body).toEqual({ session_id: 'b' }));
  });

  it('SSO accounts manage verification at the identity provider', async () => {
    mockApi({ 'GET /api/mfa/status': MFA_OFF, 'GET /api/account/sessions': { sessions: [] } });
    withApp(<Account />, { profile: { role: 'analyst', auth_source: 'oidc' }, user: 'kc' });
    expect(await screen.findByText('Managed by your identity provider')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Set up/ })).not.toBeInTheDocument();
  });
});
