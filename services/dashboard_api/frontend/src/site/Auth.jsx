import { useEffect, useRef, useState } from 'react';
import { api } from '../lib/api.js';
import { Icon } from '../ui/icons.jsx';
import { Logo } from '../ui/Logo.jsx';

const USER_RE = /^[a-z0-9][a-z0-9._-]{2,31}$/, EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

function Field({ label, name, error, hint, type = 'text', value, onChange, toggle, span, ...rest }) {
  const [show, setShow] = useState(false);
  const id = `f-${name}`;
  return <div className={`fld ${span ? 'span2' : ''} ${error ? 'has-err' : ''}`}>
    <label htmlFor={id}>{label}</label>
    <div className="fld-in">
      <input id={id} name={name} className="field" type={toggle && show ? 'text' : type} value={value} onChange={e => onChange(name, e.target.value)}
        aria-invalid={!!error} aria-describedby={error ? `${id}-e` : hint ? `${id}-h` : undefined} {...rest} />
      {toggle && <button type="button" className="eye" onClick={() => setShow(!show)} aria-label={show ? 'Hide password' : 'Show password'} aria-pressed={show}><Icon name={show ? 'eyeOff' : 'eye'} size={18} /></button>}
    </div>
    {error ? <p className="fld-err" id={`${id}-e`} role="alert">{error}</p> : hint ? <p className="fld-hint" id={`${id}-h`}>{hint}</p> : null}
  </div>;
}

function AuthFrame({ title, sub, children, wide }) {
  useEffect(() => { document.title = `${title} – PROTEGO`; }, [title]);
  return <div className="auth">
    <div className="site-bg" aria-hidden="true"><div className="dots" /><div className="glow" /></div>
    <a className="auth-back" href="#/"><Icon name="arrow" size={15} /> Back to website</a>
    <div className={`auth-card enter ${wide ? 'wide' : ''}`} style={{ '--d': '0ms' }}>
      <a className="auth-logo" href="#/"><Logo size={56} label="PROTEGO home" /></a>
      <h1>{title}</h1><p className="muted">{sub}</p>
      {children}
    </div>
  </div>;
}

const SSO_ERRORS = {
  sso_off: 'Single sign-on is not set up on this server.', sso_denied: 'The sign-in was cancelled at your identity provider.',
  sso_expired: 'The sign-in took too long or was started in another tab. Try again.', sso_state: 'The sign-in could not be verified. Try again.',
  sso_no_role: 'Your account is not in a PROTEGO group. Ask your administrator for access.',
  sso_conflict: 'Your SSO user name is already used by another PROTEGO account. Ask your administrator.',
  sso_disabled: 'This account has been disabled in PROTEGO.', sso_invalid_token: "The identity provider's answer could not be verified.",
  sso_provider_unreachable: 'The identity provider cannot be reached.', sso_provider_misconfigured: 'Single sign-on is misconfigured. Ask your administrator.',
  sso_token: 'The identity provider refused the sign-in.',
};

function MfaStep({ onDone, onCancel }) {
  const [code, setCode] = useState(''), [recovery, setRecovery] = useState(false), [msg, setMsg] = useState(''), [busy, setBusy] = useState(false);
  const ref = useRef(null);
  useEffect(() => { ref.current?.focus(); }, [recovery]);
  const submit = async ev => {
    ev.preventDefault();
    if (!code.trim()) { setMsg(recovery ? 'Enter one of your recovery codes.' : 'Enter the 6-digit code from your authenticator app.'); return; }
    setBusy(true); setMsg('');
    try { onDone(await api('/mfa/verify', recovery ? { recovery_code: code.trim() } : { code: code.replace(/\s/g, '') })); }
    catch (x) { setMsg(x.message); setCode(''); if (x.status === 401 && /expired/i.test(x.message)) setTimeout(onCancel, 1800); }
    finally { setBusy(false); }
  };
  return <form onSubmit={submit} noValidate className="auth-form">
    <p className="auth-note"><Icon name="shield" size={15} /> {recovery ? 'Each recovery code works once.' : 'Open your authenticator app and enter the current code.'}</p>
    <div className="fld"><label htmlFor="f-code">{recovery ? 'Recovery code' : 'Authentication code'}</label>
      <div className="fld-in"><input id="f-code" ref={ref} className="field mfa-code" value={code} onChange={e => setCode(e.target.value)}
        inputMode={recovery ? 'text' : 'numeric'} autoComplete="one-time-code" maxLength={recovery ? 24 : 7} placeholder={recovery ? 'xxxxx-xxxxx' : '123456'} spellCheck="false" /></div></div>
    {msg && <p className="auth-err" role="alert">{msg}</p>}
    <button className="btn primary block" disabled={busy}>{busy ? 'Checking…' : 'Verify'}</button>
    <div className="auth-links"><button type="button" className="link" onClick={() => { setRecovery(!recovery); setCode(''); setMsg(''); }}>{recovery ? 'Use the authenticator app' : 'Use a recovery code'}</button>
      <button type="button" className="link" onClick={onCancel}>Start again</button></div>
  </form>;
}

export function SignIn({ session, onSignedIn, next, error }) {
  const [f, setF] = useState({ username: '', password: '' }), [err, setErr] = useState({}), [msg, setMsg] = useState(SSO_ERRORS[error] ?? (error ? 'Single sign-on failed.' : '')), [busy, setBusy] = useState(false);
  const [mfaStep, setMfaStep] = useState(false);
  const set = (k, v) => { setF(x => ({ ...x, [k]: v })); setErr(e => ({ ...e, [k]: undefined })); };
  const first = useRef(null);
  useEffect(() => { first.current?.focus(); }, []);
  if (session && !session.login_required) return <AuthFrame title="Sign-in is not set up" sub="This server runs without accounts, so the dashboard is open."><a className="btn primary block" href="#/dashboard">Open dashboard</a></AuthFrame>;
  if (mfaStep) return <AuthFrame title="Two-step verification" sub="Your password was correct. Confirm it's you.">
    <MfaStep onDone={r => onSignedIn(r, next)} onCancel={() => { setMfaStep(false); setF({ username: f.username, password: '' }); }} /></AuthFrame>;
  const submit = async ev => {
    ev.preventDefault();
    const e = {};
    if (!f.username.trim()) e.username = 'Enter your user name.';
    if (!f.password) e.password = 'Enter your password.';
    setErr(e); setMsg('');
    if (Object.keys(e).length) return;
    setBusy(true);
    try {
      const r = await api('/login', { username: f.username.trim(), password: f.password });
      if (r.mfa_required) setMfaStep(true); else onSignedIn(r, next);
    }
    catch (x) { setMsg(x.status === 0 ? x.message : x.message || 'Sign-in failed.'); setF(v => ({ ...v, password: '' })); }
    finally { setBusy(false); }
  };
  const sso = session?.oidc?.enabled, local = session?.local_login !== false;
  const ssoHref = `/api/auth/oidc/start${next ? `?next=${encodeURIComponent(next)}` : ''}`;
  return <AuthFrame title="Sign in" sub="Welcome back. Sign in to your security dashboard.">
    {next && <p className="auth-note"><Icon name="shield" size={15} /> Sign in to continue to the page you asked for.</p>}
    {sso && <a className={`btn ${local ? '' : 'primary'} block sso-btn`} href={ssoHref}><Icon name="shield" size={16} /> {session.oidc.label || 'Sign in with SSO'}</a>}
    {sso && local && <div className="auth-or" role="separator"><span>or with your password</span></div>}
    {!local && msg && <p className="auth-err" role="alert">{msg}</p>}
    {local ? <form onSubmit={submit} noValidate className="auth-form">
      {session?.break_glass && <p className="auth-note warn"><Icon name="alert" size={15} /> Emergency access is on. Only the built-in administrator can use a password, and every use is audited.</p>}
      <Field label="User name" name="username" value={f.username} onChange={set} error={err.username} autoComplete="username" ref={first} autoCapitalize="none" spellCheck="false" maxLength={64} />
      <Field label="Password" name="password" type="password" toggle value={f.password} onChange={set} error={err.password} autoComplete="current-password" maxLength={256} />
      {msg && <p className="auth-err" role="alert">{msg}</p>}
      <button className="btn primary block" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
    </form> : !sso && <p className="auth-err" role="alert">No sign-in method is available. Ask your administrator.</p>}
    {session?.signup !== 'off' && <p className="auth-alt">New to PROTEGO? <a href="#/signup">Request access</a></p>}
  </AuthFrame>;
}

function strength(p) {
  let s = 0;
  if (p.length >= 12) s++; if (p.length >= 16) s++;
  if (/[a-z]/.test(p) && /[A-Z]/.test(p)) s++; if (/\d/.test(p)) s++; if (/[^A-Za-z0-9]/.test(p)) s++;
  return Math.min(4, s);
}

export function SignUp({ session }) {
  const blank = { display_name: '', username: '', email: '', password: '', confirm: '', note: '' };
  const [f, setF] = useState(blank), [err, setErr] = useState({}), [msg, setMsg] = useState(''), [busy, setBusy] = useState(false), [done, setDone] = useState(null);
  const set = (k, v) => { setF(x => ({ ...x, [k]: k === 'username' ? v.toLowerCase() : v })); setErr(e => ({ ...e, [k]: undefined })); };
  if (session && (!session.login_required || session.signup === 'off')) return <AuthFrame title="Sign-up is closed" sub="New accounts are not accepted on this server. Ask an administrator for access."><a className="btn primary block" href="#/signin">Go to sign in</a></AuthFrame>;
  if (done) return <AuthFrame title="Request received" sub="Your account has been created and is waiting for an administrator.">
    <div className="auth-ok"><Icon name="check" size={22} /><p>You can sign in as <b>{done.username}</b> once an administrator activates the account. New accounts start with read-only access.</p></div>
    <a className="btn primary block" href="#/signin">Go to sign in</a></AuthFrame>;
  const validate = () => {
    const e = {};
    if (!f.display_name.trim()) e.display_name = 'Enter your name.';
    if (!USER_RE.test(f.username)) e.username = '3–32 characters: lower-case letters, digits, dot, dash or underscore, starting with a letter or digit.';
    if (!EMAIL_RE.test(f.email.trim())) e.email = 'Enter a valid email address.';
    if (f.password.length < 12) e.password = 'Use at least 12 characters.';
    else if (!/[A-Za-z]/.test(f.password) || !/\d/.test(f.password)) e.password = 'Use letters and at least one digit.';
    else if (f.username && f.password.toLowerCase().includes(f.username)) e.password = 'The password must not contain your user name.';
    if (f.confirm !== f.password) e.confirm = 'The passwords do not match.';
    return e;
  };
  const submit = async ev => {
    ev.preventDefault();
    const e = validate(); setErr(e); setMsg('');
    if (Object.keys(e).length) { document.getElementById(`f-${Object.keys(e)[0]}`)?.focus(); return; }
    setBusy(true);
    try {
      const r = await api('/register', { username: f.username, email: f.email.trim(), display_name: f.display_name.trim(), password: f.password, note: f.note.trim() });
      setDone(r);
    } catch (x) { if (x.fields) setErr(x.fields); setMsg(x.message); }
    finally { setBusy(false); }
  };
  const s = strength(f.password);
  return <AuthFrame wide title="Request access" sub="An administrator reviews every request. New accounts start read-only.">
    <form onSubmit={submit} noValidate className="auth-form two">
      <Field label="Full name" name="display_name" value={f.display_name} onChange={set} error={err.display_name} autoComplete="name" maxLength={120} />
      <Field label="User name" name="username" value={f.username} onChange={set} error={err.username} autoComplete="username" autoCapitalize="none" spellCheck="false" maxLength={32} hint="Lower-case, used to sign in." />
      <Field label="Work email" name="email" type="email" value={f.email} onChange={set} error={err.email} autoComplete="email" maxLength={254} span />
      <div className="fld-wrap">
        <Field label="Password" name="password" type="password" toggle value={f.password} onChange={set} error={err.password} autoComplete="new-password" maxLength={256} hint="12+ characters with letters and a digit." />
        {f.password && <div className={`pw-meter s${s}`} aria-label={`Password strength ${['very weak', 'weak', 'fair', 'good', 'strong'][s]}`}><i /><i /><i /><i /><span>{['Very weak', 'Weak', 'Fair', 'Good', 'Strong'][s]}</span></div>}
      </div>
      <Field label="Confirm password" name="confirm" type="password" toggle value={f.confirm} onChange={set} error={err.confirm} autoComplete="new-password" maxLength={256} />
      <div className="fld span2"><label htmlFor="f-note">Why do you need access? <span className="muted">(optional)</span></label>
        <textarea id="f-note" className="field" value={f.note} onChange={e => set('note', e.target.value)} maxLength={500} rows={2} /></div>
      {msg && <p className="auth-err span2" role="alert">{msg}</p>}
      <button className="btn primary block span2" disabled={busy}>{busy ? 'Sending…' : 'Request access'}</button>
    </form>
    <p className="auth-alt">Already have an account? <a href="#/signin">Sign in</a></p>
  </AuthFrame>;
}
