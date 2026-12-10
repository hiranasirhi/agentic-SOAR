// Public website. Everything described here exists in this repository;
// previews use sample data and say so. No customers, certifications,
// addresses or statistics are claimed.
import { useEffect, useState } from 'react';
import { Icon } from '../ui/icons.jsx';
import { reducedMotion } from '../lib/hooks.js';
import HeroDemo from './HeroDemo.jsx';
import ProductTour from './ProductTour.jsx';
import { Reveal, Capabilities, Workflow, Architecture, HumanLoop, Integrations, Why } from './Sections.jsx';
import { Logo } from '../ui/Logo.jsx';

const scrollTo = id => document.getElementById(id)?.scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth', block: 'start' });
const LINKS = [['top', 'Home'], ['platform', 'Platform'], ['capabilities', 'Capabilities'], ['how', 'How it works'], ['about', 'About']];

function SiteNav({ session, start }) {
  const [open, setOpen] = useState(false), [solid, setSolid] = useState(false), [cur, setCur] = useState('top');
  useEffect(() => {
    const on = () => {
      setSolid(scrollY > 20);
      // the section whose top most recently passed under the nav
      let c = 'top', best = -Infinity;
      for (const [id] of LINKS) { const t = document.getElementById(id)?.getBoundingClientRect().top; if (t !== undefined && t < 140 && t > best) { best = t; c = id; } }
      if (innerHeight + scrollY >= document.documentElement.scrollHeight - 4) c = 'about';
      setCur(c);
    };
    on(); addEventListener('scroll', on, { passive: true }); return () => removeEventListener('scroll', on);
  }, []);
  const jump = id => { setOpen(false); scrollTo(id); };
  return <header className={`site-nav ${solid ? 'solid' : ''} ${open ? 'open' : ''}`}>
    <a className="brand" href="#/" onClick={e => { e.preventDefault(); jump('top'); }}><Logo size={32} /><span>PROTEGO</span></a>
    <nav aria-label="Website">{LINKS.map(([id, t]) => <button key={id} className={`nav-link ${cur === id ? 'cur' : ''}`} onClick={() => jump(id)}>{t}</button>)}</nav>
    <div className="site-actions">
      {session?.user ? <a className="btn primary" href="#/dashboard">Open dashboard</a> : <>
        <a className="nav-link signin" href="#/signin">Sign in</a>
        <a className="btn primary" href={start}>Get started</a></>}
    </div>
    <button className="icon-btn site-menu" aria-label={open ? 'Close menu' : 'Open menu'} aria-expanded={open} onClick={() => setOpen(!open)}><Icon name={open ? 'close' : 'menu'} size={18} /></button>
  </header>;
}

const FACTS = [['6', 'specialised agents', 'triage to learning'], ['4', 'response actions', 'block, isolate, disable, kill'], ['3', 'verification checks', 'at T+0, T+5 and T+15'], ['1', 'local LLM', 'no cloud AI required']];

export default function Landing({ session }) {
  useEffect(() => { document.title = 'PROTEGO – Agentic Security Operations'; }, []);
  const start = session?.user ? '#/dashboard' : session?.signup === 'off' ? '#/signin' : '#/signup';
  return <div className="site">
    <div className="site-bg" aria-hidden="true"><div className="dots" /><div className="glow" /></div>
    <SiteNav session={session} start={start} />
    <main id="top">
      <section className="hero2">
        <div className="hero2-copy">
          <span className="eyebrow enter" style={{ '--d': '0ms' }}>Agentic SOAR platform</span>
          <h1 className="enter" style={{ '--d': '90ms' }}>Security operations.<br /><span className="hl">Reimagined with intelligent agents.</span></h1>
          <p className="lead enter" style={{ '--d': '180ms' }}>PROTEGO is an AI-powered Security Orchestration, Automation and Response platform that brings intelligent security agents, human oversight and continuous learning into one unified security workflow.</p>
          <div className="hero-cta enter" style={{ '--d': '270ms' }}>
            <button className="btn primary lg" onClick={() => scrollTo('platform')}>Explore the platform<Icon name="arrow" size={16} /></button>
            <a className="btn ghost lg" href={start}>{session?.user ? 'Open dashboard' : 'Get started'}</a>
          </div>
        </div>
        <div className="hero2-vis enter" style={{ '--d': '220ms' }}><HeroDemo /></div>
      </section>

      <Reveal as="section" className="facts" aria-label="Platform facts">{FACTS.map(([n, t, s]) => <div key={t}><b>{n}</b><span>{t}<small>{s}</small></span></div>)}</Reveal>

      <Capabilities />
      <Workflow />
      <Architecture />
      <HumanLoop />
      <ProductTour />
      <Integrations />
      <Why />

      <section className="lp-sec">
        <Reveal className="cta2">
          <div className="cta2-bg" aria-hidden="true"><i /><i /><i /></div>
          <h2>Take control of your <span className="hl">security operations.</span></h2>
          <p>Explore a more intelligent approach to threat detection, investigation and response.</p>
          <div className="hero-cta"><a className="btn primary lg" href={start}>{session?.user ? 'Open dashboard' : 'Get started'}<Icon name="arrow" size={16} /></a>{!session?.user && <a className="btn ghost lg" href="#/signin">Sign in</a>}</div>
        </Reveal>
      </section>
    </main>
    <footer id="about" className="foot2">
      <div className="foot2-brand">
        <a className="brand" href="#/" onClick={e => { e.preventDefault(); scrollTo('top'); }}><Logo size={32} /><span>PROTEGO</span></a>
        <p>A self-healing, agentic SOAR platform with human-governed response. Open source and self-hosted, built as a final-year project.</p>
      </div>
      <nav aria-label="Product"><b>Product</b>{[['platform', 'Platform'], ['capabilities', 'Capabilities'], ['how', 'How it works'], ['product', 'Dashboard']].map(([id, t]) => <button key={id} className="nav-link" onClick={() => scrollTo(id)}>{t}</button>)}</nav>
      <nav aria-label="Trust"><b>Trust</b>{[['oversight', 'Human oversight'], ['integrations', 'Integrations'], ['why', 'Why PROTEGO']].map(([id, t]) => <button key={id} className="nav-link" onClick={() => scrollTo(id)}>{t}</button>)}</nav>
      <nav aria-label="Account"><b>Account</b><a href="#/signin">Sign in</a>{session?.signup !== 'off' && <a href="#/signup">Get started</a>}</nav>
      <div className="foot2-base"><span>© {new Date().getFullYear()} PROTEGO</span><button className="nav-link" onClick={() => scrollTo('top')}>Back to top ↑</button></div>
    </footer>
  </div>;
}
