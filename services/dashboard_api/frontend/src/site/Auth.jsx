import { useEffect, useRef, useState } from 'react';
import { api } from '../lib/api.js';
import { Icon } from '../ui/icons.jsx';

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
    <div className="cyber-bg" aria-hidden="true"><div className="grid-lines" /><div className="orb o1" /><div className="orb o2" /></div>
    <a className="auth-back" href="#/"><Icon name="arrow" size={15} /> Back to website</a>
    <div className={`auth-card enter ${wide ? 'wide' : ''}`} style={{ '--d': '0ms' }}>
      <a className="auth-logo" href="#/"><img src="/static/logo.svg" alt="PROTEGO" /></a>
      <h1>{title}</h1><p className="muted">{sub}</p>
      {children}
    </div>
  </div>;
}

export function SignIn({ session, onSignedIn, next }) {
  const [f, setF] = useState({ username: '', password: '' }), [err, setErr] = useState({}), [msg, setMsg] = useState(''), [busy, setBusy] = useState(false);
  const set = (k, v) => { setF(x => ({ ...x, [k]: v })); setErr(e => ({ ...e, [k]: undefined })); };
  const first = useRef(null);
  useEffect(() => { first.current?.focus(); }, []);
  if (session && !session.login_required) return <AuthFrame title="Sign-in is not set up" sub="This server runs without accounts, so the dashboard is open."><a className="btn primary block" href="#/dashboard">Open dashboard</a></AuthFrame>;
  const submit = async ev => {
    ev.preventDefault();
    const e = {};
    if (!f.username.trim()) e.username = 'Enter your user name.';
    if (!f.password) e.password = 'Enter your password.';
    setErr(e); setMsg('');
    if (Object.keys(e).length) return;
    setBusy(true);
    try { const r = await api('/login', { username: f.username.trim(), password: f.password }); onSignedIn(r, next); }
    catch (x) { setMsg(x.status === 0 ? x.message : x.message || 'Sign-in failed.'); setF(v => ({ ...v, password: '' })); }
    finally { setBusy(false); }
  };
  return <AuthFrame title="Sign in" sub="Use your PROTEGO account to open the security dashboard.">
    {next && <p className="auth-note"><Icon name="shield" size={15} /> Sign in to continue to the page you asked for.</p>}
    <form onSubmit={submit} noValidate className="auth-form">
      <Field label="User name" name="username" value={f.username} onChange={set} error={err.username} autoComplete="username" ref={first} autoCapitalize="none" spellCheck="false" maxLength={64} />
      <Field label="Password" name="password" type="password" toggle value={f.password} onChange={set} error={err.password} autoComplete="current-password" maxLength={256} />
      {msg && <p className="auth-err" role="alert">{msg}</p>}
      <button className="btn primary block" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
    </form>
    {session?.signup !== 'off' && <p className="auth-alt">New to PROTEGO? <a href="#/signup">Request an account</a></p>}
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
  return <AuthFrame wide title="Request an account" sub="An administrator reviews every request. New accounts can view incidents; only analysts and administrators can approve actions.">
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
      <button className="btn primary block span2" disabled={busy}>{busy ? 'Sending…' : 'Request account'}</button>
    </form>
    <p className="auth-alt">Already have an account? <a href="#/signin">Sign in</a></p>
  </AuthFrame>;
}
