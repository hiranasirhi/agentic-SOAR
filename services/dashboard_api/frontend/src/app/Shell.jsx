import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { api, ROLE_LABEL } from '../lib/api.js';
import { useApp, go } from '../lib/hooks.js';
import { useTheme } from '../lib/theme.js';
import { Icon } from '../ui/icons.jsx';
import { Logo } from '../ui/Logo.jsx';

export const NAV = [
  ['Monitor', [['dashboard', 'Overview', 'dashboard'], ['incidents', 'Incidents', 'incidents'], ['analyst', 'Approvals', 'analyst'], ['metrics', 'Metrics', 'metrics']]],
  ['Platform', [['agents', 'Agent Health', 'agents'], ['learning', 'Learning Agent', 'learning'], ['verification', 'Verification', 'verification'], ['system', 'Self-Healing & System', 'system']]],
  ['Administration', [['users', 'Users', 'users'], ['audit', 'Audit Log', 'audit']], 'admin'],
];
export const TITLES = { ...Object.fromEntries(NAV.flatMap(g => g[1]).map(([k, t]) => [k, t])), account: 'Account security' };

function usePending(enabled) {
  const [n, setN] = useState(0);
  useEffect(() => {
    let dead = false;
    const load = () => !document.hidden && api('/approvals').then(r => !dead && setN(r.approvals?.length ?? 0), () => {});
    load(); const t = setInterval(load, 10000);
    return () => { dead = true; clearInterval(t); };
  }, [enabled]);
  return n;
}
function usePendingUsers(enabled) {
  const [n, setN] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    let dead = false;
    const load = () => !document.hidden && api('/users').then(r => !dead && setN(r.pending ?? 0), () => {});
    load(); const t = setInterval(load, 30000);
    return () => { dead = true; clearInterval(t); };
  }, [enabled]);
  return n;
}

function ThemeToggle() {
  const [theme, toggle] = useTheme(), light = theme === 'light';
  return <button type="button" className="theme-toggle" role="switch" aria-checked={light} aria-label="Light mode" title={`Switch to ${light ? 'dark' : 'light'} mode`} onClick={toggle}>
    <span className="ico"><Icon name={light ? 'sun' : 'moon'} size={18} /></span><span className="label">Light mode</span><span className="track" aria-hidden="true" />
  </button>;
}

export default function Shell({ section, crumb, children }) {
  const { profile, isAdmin, signOut, user } = useApp();
  const [open, setOpen] = useState(false);
  const pending = usePending(true), pendingUsers = usePendingUsers(isAdmin);
  const nav = useRef(null), [ind, setInd] = useState(null);
  useLayoutEffect(() => {
    const el = nav.current?.querySelector('a[aria-current]');
    setInd(el ? { top: el.offsetTop, height: el.offsetHeight } : null);
  }, [section, isAdmin, pending, pendingUsers]);
  useEffect(() => { setOpen(false); }, [section, crumb]);
  useEffect(() => { document.body.classList.toggle('nav-open', open); return () => document.body.classList.remove('nav-open'); }, [open]);
  useEffect(() => { document.title = `${crumb} – PROTEGO`; }, [crumb]);
  const [q, setQ] = useState('');
  const search = e => { e.preventDefault(); const v = q.trim(); setQ(''); go(`#/incidents?q=${encodeURIComponent(v)}`); };
  const count = k => k === 'analyst' ? pending : k === 'users' ? pendingUsers : 0;
  return <div className="app">
    <aside className="side" id="side" aria-label="Sidebar">
      <a className="brand" href="#/dashboard"><Logo size={34} /><span>PROTEGO<small>Agentic SOAR</small></span></a>
      <nav ref={nav} aria-label="Dashboard">
        {ind && <span className="nav-ind" style={{ transform: `translateY(${ind.top}px)`, height: ind.height }} aria-hidden="true" />}
        {NAV.filter(g => g[2] !== 'admin' || isAdmin).map(([label, items]) => <div key={label} className="nav-group"><div className="side-label">{label}</div>
          {items.map(([k, t, i]) => <a key={k} href={`#/${k}`} title={t} aria-current={section === k ? 'page' : undefined}><span className="ico"><Icon name={i} size={18} /></span><span className="label">{t}</span>{count(k) > 0 && <span className="count" title={k === 'analyst' ? 'Waiting for a decision' : 'Account requests'}>{count(k)}</span>}</a>)}</div>)}
      </nav>
      <ThemeToggle />
      <div className="side-foot">
        <span className="avatar" aria-hidden="true">{(profile?.display_name ?? user ?? '?').charAt(0)}</span>
        <span className="who-text"><b>{profile?.display_name ?? user}</b><small>{ROLE_LABEL[profile?.role] ?? 'Viewer'}</small></span>
        <a className="icon-btn ghost" href="#/account" title="Account security" aria-label="Account security"><Icon name="shield" size={17} /></a>
        <button className="icon-btn ghost" onClick={signOut} title="Sign out" aria-label="Sign out"><Icon name="logout" size={17} /></button>
      </div>
    </aside>
    <div className="scrim" onClick={() => setOpen(false)} />
    <div className="shell">
      <header className="top">
        <button className="icon-btn" id="menu" aria-label="Open menu" aria-controls="side" aria-expanded={open} onClick={() => setOpen(!open)}><Icon name="menu" size={18} /></button>
        <div className="crumb"><a href="#/">PROTEGO</a><span aria-hidden="true">/</span><b>{crumb}</b></div>
        <div className="top-right">
          <span className="live" title="Pages reload their data every 10 seconds">Live</span>
          <form id="search" role="search" onSubmit={search}>
            <input name="q" type="search" value={q} onChange={e => setQ(e.target.value)} placeholder="Search incidents" aria-label="Search incidents" autoComplete="off" />
            <button className="icon-btn blue" aria-label="Search"><Icon name="search" size={16} /></button>
          </form>
        </div>
      </header>
      <main id="main" tabIndex={-1} key={crumb} className="page-in">{children}</main>
    </div>
  </div>;
}
