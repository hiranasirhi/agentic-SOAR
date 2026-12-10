import { StrictMode, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { api } from './lib/api.js';
import { AppCtx, useRoute, go } from './lib/hooks.js';
import Landing from './site/Landing.jsx';
import { SignIn, SignUp } from './site/Auth.jsx';
import Shell, { TITLES } from './app/Shell.jsx';
import Overview from './app/Overview.jsx';
import Incidents, { Alerts } from './app/Incidents.jsx';
import Detail from './app/Detail.jsx';
import { Agents, Learning, Verification, System, Analyst, Metrics, Users, Audit } from './app/Pages.jsx';
import Account from './app/Account.jsx';
import { Card, Empty } from './ui/ui.jsx';
import { Logo } from './ui/Logo.jsx';

const PAGES = { account: Account, dashboard: Overview, agents: Agents, learning: Learning, verification: Verification, system: System, analyst: Analyst, metrics: Metrics, users: Users, audit: Audit };
const ADMIN = new Set(['users', 'audit']);
const PUBLIC = new Set(['', 'signin', 'signup', 'login', 'register']);

// One tooltip for every element with data-tip="Title|line|line".
function Tooltip() {
  const [tip, setTip] = useState(null);
  useEffect(() => {
    const move = ev => {
      const el = ev.target.closest?.('[data-tip]');
      setTip(el ? { lines: el.dataset.tip.split('|'), x: ev.clientX, y: ev.clientY } : null);
    };
    addEventListener('mousemove', move, { passive: true });
    return () => removeEventListener('mousemove', move);
  }, []);
  const ref = useRef(null);
  useEffect(() => {
    const t = ref.current; if (!t || !tip) return;
    t.style.left = Math.min(tip.x + 14, innerWidth - t.offsetWidth - 8) + 'px';
    t.style.top = Math.max(8, tip.y - t.offsetHeight - 12) + 'px';
  });
  if (!tip) return null;
  return <div ref={ref} className="tip" role="tooltip">{tip.lines.map((l, n) => n ? <div key={n}>{l}</div> : <b key={n}>{l}</b>)}</div>;
}

function Toasts({ items }) {
  return <div className="toasts" role="status" aria-live="polite">{items.map(t => <div key={t.id} className={`toast ${t.bad ? 'bad' : ''}`}>{t.msg}</div>)}</div>;
}

// Modal confirm with an optional text field and checkbox. Resolves {value, checked} or null.
function AskDialog({ req, close }) {
  const ref = useRef(null), [v, setV] = useState(req.value ?? ''), [c, setC] = useState(false);
  useEffect(() => { const d = ref.current; d.showModal(); const t = d.querySelector('textarea,button.primary,button.danger'); t?.focus(); }, []);
  const submit = e => { e.preventDefault(); if (req.required && !v.trim()) return; close({ value: v.trim(), checked: c }); };
  return <dialog ref={ref} className="modal" onCancel={e => { e.preventDefault(); close(null); }} aria-labelledby="dlg-h">
    <form onSubmit={submit}><h2 id="dlg-h">{req.title}</h2><p className="muted">{req.text}</p>
      {req.label !== null && <label>{req.label ?? 'Reason'}<textarea className="field" value={v} onChange={e => setV(e.target.value)} required={req.required} maxLength={2000} /></label>}
      {req.check && <label className="check"><input type="checkbox" checked={c} onChange={e => setC(e.target.checked)} /> {req.check}</label>}
      <div className="btns"><button type="button" className="btn" onClick={() => close(null)}>Cancel</button><button className={`btn ${req.tone ?? 'primary'}`} disabled={req.required && !v.trim()}>{req.button}</button></div></form>
  </dialog>;
}

export function App() {
  const route = useRoute();
  const [session, setSession] = useState(null), [down, setDown] = useState(false);
  const [toasts, setToasts] = useState([]), [dialog, setDialog] = useState(null);
  const [hours, setHours] = useState(720);
  const load = useCallback(() => api('/session').then(s => { setSession(s); setDown(false); return s; }, () => { setDown(true); setTimeout(load, 4000); }), []);
  useEffect(() => { load(); }, [load]);

  const toast = useCallback((msg, bad) => {
    const id = Math.random();
    setToasts(t => [...t.slice(-2), { id, msg, bad }]);
    setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), 4500);
  }, []);
  const ask = useCallback(req => new Promise(done => setDialog({ req, done })), []);
  const authLost = useCallback(() => { setSession(s => ({ ...s, user: null, profile: null })); toast('Your session has ended. Please sign in again.', true); }, [toast]);
  const signOut = useCallback(async () => {
    let r = {};
    try { r = await api('/logout', {}); } catch { /* signing out anyway */ }
    setSession(s => ({ ...s, user: null, profile: null }));
    // SSO: also end the identity provider's session, which returns to the website
    if (r.logout_url) location.assign(r.logout_url); else go('#/');
  }, []);
  const onSignedIn = useCallback((r, next) => {
    setSession(s => ({ ...s, user: r.user, profile: r.profile }));
    if (r.profile?.mfa_setup_required) return go('#/account');
    go(next && next.startsWith('#/') && !next.startsWith('#/sign') ? next : '#/dashboard');
  }, []);

  const profile = session?.profile, user = session?.user;
  const ctx = useMemo(() => ({
    session, profile, user, hours, setHours, toast, ask, authLost, signOut,
    isAdmin: profile?.role === 'admin', canWrite: profile?.role === 'admin' || profile?.role === 'analyst', canApprove: !!profile?.can_approve,
  }), [session, profile, user, hours, toast, ask, authLost, signOut]);

  // Protected pages are only reachable after sign-in; the API enforces the same rule.
  const [head = '', sub] = route.path;
  const isPublic = PUBLIC.has(head);
  useEffect(() => {
    if (!session) return;
    if (!isPublic && session.login_required && !session.user) go(`#/signin?next=${encodeURIComponent('#/' + route.raw)}`);
    if ((head === 'signin' || head === 'login') && session.user) go('#/dashboard');
    // An enrolment-only session can do nothing but set up two-step verification.
    if (session.profile?.mfa_setup_required && !isPublic && head !== 'account') go('#/account');
  }, [session, isPublic, head, route.raw]);
  useEffect(() => { scrollTo(0, 0); }, [head, sub]);

  let page;
  if (!session) page = <div className="boot">{down ? 'Cannot reach the PROTEGO server. Trying again…' : <span className="boot-logo"><Logo size={72} />PROTEGO</span>}</div>;
  else if (head === '') page = <Landing session={session} />;
  else if (head === 'signin' || head === 'login') page = <SignIn session={session} onSignedIn={onSignedIn} next={route.query.get('next')} error={route.query.get('error')} />;
  else if (head === 'signup' || head === 'register') page = <SignUp session={session} />;
  else if (session.login_required && !session.user) page = <div className="boot">Redirecting to sign in…</div>;
  else {
    let body, section = head, crumb;
    if (head === 'incident' && sub) { body = <Detail key={sub} id={sub} query={route.query} />; section = 'incidents'; crumb = `Incident ${sub}`; }
    else if (head === 'incidents') { body = sub === 'alerts' ? <Alerts /> : <Incidents query={route.query} />; crumb = sub === 'alerts' ? 'Live Alerts' : 'Incidents'; }
    else if (ADMIN.has(head) && !ctx.isAdmin) { body = <Card><Empty title="Administrators only">Ask an administrator if you need this page.</Empty></Card>; crumb = TITLES[head]; }
    else if (PAGES[head]) { const P = PAGES[head]; body = <P />; crumb = TITLES[head]; }
    else { body = <Card><Empty title="Page not found"><a href="#/dashboard">Go to the overview</a></Empty></Card>; crumb = 'Not found'; section = ''; }
    page = <Shell section={section} crumb={crumb}>{body}</Shell>;
  }
  return <AppCtx.Provider value={ctx}>
    {page}
    <Tooltip /><Toasts items={toasts} />
    {dialog && <AskDialog req={dialog.req} close={v => { dialog.done(v); setDialog(null); }} />}
  </AppCtx.Provider>;
}

// Tests import App without a #root element.
const root = document.getElementById('root');
if (root) createRoot(root).render(<StrictMode><App /></StrictMode>);
