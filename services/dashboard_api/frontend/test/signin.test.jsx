import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SignIn } from '../src/site/Auth.jsx';
import { mockApi, reply } from './fetch.js';

const SESSION = { login_required: true, user: null, signup: 'approval', local_login: true, break_glass: false, oidc: { enabled: false } };
const type = (label, v) => fireEvent.change(screen.getByLabelText(label), { target: { value: v } });
const submit = name => fireEvent.click(screen.getByRole('button', { name }));

describe('SignIn', () => {
  it('validates before sending anything', async () => {
    const calls = mockApi();
    render(<SignIn session={SESSION} onSignedIn={() => {}} />);
    submit('Sign in');
    expect(await screen.findByText('Enter your user name.')).toBeInTheDocument();
    expect(screen.getByText('Enter your password.')).toBeInTheDocument();
    expect(calls).toHaveLength(0);
  });

  it('signs in and passes the next page on', async () => {
    const r = { user: 'ana', profile: { role: 'analyst' } };
    const calls = mockApi({ 'POST /api/login': r });
    const onSignedIn = vi.fn();
    render(<SignIn session={SESSION} onSignedIn={onSignedIn} next="#/incidents" />);
    type('User name', '  ana ');
    type('Password', 'pw');
    submit('Sign in');
    await waitFor(() => expect(onSignedIn).toHaveBeenCalledWith(r, '#/incidents'));
    expect(calls[0].body).toEqual({ username: 'ana', password: 'pw' });
  });

  it('shows the server message and clears the password', async () => {
    mockApi({ 'POST /api/login': reply(401, { detail: 'Wrong user name or password.' }) });
    render(<SignIn session={SESSION} onSignedIn={() => {}} />);
    type('User name', 'ana');
    type('Password', 'bad');
    submit('Sign in');
    expect(await screen.findByRole('alert')).toHaveTextContent('Wrong user name or password.');
    expect(screen.getByLabelText('Password')).toHaveValue('');
  });

  it('asks for the second factor, handles a wrong code, then accepts a recovery code', async () => {
    const done = { user: 'ana', profile: { role: 'analyst', session_method: 'mfa' } };
    const calls = mockApi({
      'POST /api/login': { mfa_required: true },
      'POST /api/mfa/verify': req => req.body.recovery_code ? done : reply(401, { detail: 'That code is not correct.' }),
    });
    const onSignedIn = vi.fn();
    render(<SignIn session={SESSION} onSignedIn={onSignedIn} />);
    type('User name', 'ana');
    type('Password', 'pw');
    submit('Sign in');
    expect(await screen.findByText('Two-step verification')).toBeInTheDocument();
    expect(onSignedIn).not.toHaveBeenCalled();

    type('Authentication code', '000000');
    submit('Verify');
    expect(await screen.findByRole('alert')).toHaveTextContent('That code is not correct.');

    fireEvent.click(screen.getByRole('button', { name: 'Use a recovery code' }));
    type('Recovery code', 'abcde-12345');
    submit('Verify');
    await waitFor(() => expect(onSignedIn).toHaveBeenCalledWith(done, undefined));
    expect(calls.at(-1).body).toEqual({ recovery_code: 'abcde-12345' });
  });

  it('"Start again" returns to the password form without the password', async () => {
    mockApi({ 'POST /api/login': { mfa_required: true } });
    render(<SignIn session={SESSION} onSignedIn={() => {}} />);
    type('User name', 'ana');
    type('Password', 'pw');
    submit('Sign in');
    fireEvent.click(await screen.findByRole('button', { name: 'Start again' }));
    expect(screen.getByLabelText('User name')).toHaveValue('ana');
    expect(screen.getByLabelText('Password')).toHaveValue('');
  });

  it('offers SSO next to the password form and keeps the next page', () => {
    render(<SignIn session={{ ...SESSION, oidc: { enabled: true, label: 'Sign in with Keycloak' } }} onSignedIn={() => {}} next="#/analyst" />);
    const link = screen.getByRole('link', { name: /Sign in with Keycloak/ });
    expect(link).toHaveAttribute('href', '/api/auth/oidc/start?next=%23%2Fanalyst');
    expect(screen.getByRole('separator')).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
  });

  it('SSO-only servers show no password form', () => {
    render(<SignIn session={{ ...SESSION, local_login: false, oidc: { enabled: true, label: 'Company SSO' } }} onSignedIn={() => {}} />);
    expect(screen.getByRole('link', { name: /Company SSO/ })).toHaveClass('primary');
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
  });

  it('explains SSO errors from the callback', () => {
    render(<SignIn session={{ ...SESSION, oidc: { enabled: true } }} onSignedIn={() => {}} error="sso_no_role" />);
    expect(screen.getByRole('alert')).toHaveTextContent('not in a PROTEGO group');
  });

  it('warns when emergency (break-glass) access is on', () => {
    render(<SignIn session={{ ...SESSION, break_glass: true }} onSignedIn={() => {}} />);
    expect(screen.getByText(/Emergency access is on/)).toBeInTheDocument();
  });
});
