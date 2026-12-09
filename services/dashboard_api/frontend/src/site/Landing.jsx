// Public website. Everything described here exists in this repository;
// no customers, certifications, addresses or statistics are claimed.
import { useEffect, useState } from 'react';
import { Icon } from '../ui/icons.jsx';
import { useReveal, reducedMotion } from '../lib/hooks.js';

const SECTIONS = [['platform', 'Platform'], ['features', 'Features'], ['how', 'How it works'], ['architecture', 'Architecture'], ['about', 'About']];
const scrollTo = id => document.getElementById(id)?.scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth', block: 'start' });

function Reveal({ as: Tag = 'div', className = '', children, delay = 0, ...rest }) {
  const ref = useReveal();
  return <Tag ref={ref} className={`reveal ${className}`} style={{ transitionDelay: `${delay}ms` }} {...rest}>{children}</Tag>;
}

function SiteNav({ session }) {
  const [open, setOpen] = useState(false), [solid, setSolid] = useState(false);
  useEffect(() => { const on = () => setSolid(scrollY > 24); on(); addEventListener('scroll', on, { passive: true }); return () => removeEventListener('scroll', on); }, []);
  const jump = id => { setOpen(false); scrollTo(id); };
  return <header className={`site-nav ${solid ? 'solid' : ''} ${open ? 'open' : ''}`}>
    <a className="brand" href="#/" onClick={e => { e.preventDefault(); setOpen(false); scrollTo('top'); }}><img src="/static/logo.svg" alt="" /><span>PROTEGO<small>Agentic SOAR</small></span></a>
    <nav aria-label="Website">
      <button className="nav-link" onClick={() => jump('top')}>Home</button>
      {SECTIONS.map(([id, t]) => <button key={id} className="nav-link" onClick={() => jump(id)}>{t}</button>)}
    </nav>
    <div className="site-actions">
      {session?.user ? <a className="btn primary" href="#/dashboard">Open dashboard <Icon name="arrow" size={16} /></a> : <>
        <a className="btn ghost" href="#/signin">Sign in</a>
        {session?.signup !== 'off' && <a className="btn primary" href="#/signup">Get started</a>}</>}
    </div>
    <button className="icon-btn site-menu" aria-label={open ? 'Close menu' : 'Open menu'} aria-expanded={open} onClick={() => setOpen(!open)}><Icon name={open ? 'close' : 'menu'} size={18} /></button>
  </header>;
}

// A drawn picture of the product (not live data, no numbers).
function HeroArt() {
  return <div className="hero-art" aria-hidden="true">
    <svg viewBox="0 0 520 380">
      <defs>
        <linearGradient id="ha-card" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor="#13302d" /><stop offset="1" stopColor="#0a1918" /></linearGradient>
        <linearGradient id="ha-line" x1="0" x2="1"><stop offset="0" stopColor="#1fb89c" /><stop offset="1" stopColor="#2ee6c1" /></linearGradient>
      </defs>
      <rect x="10" y="10" width="500" height="360" rx="20" fill="url(#ha-card)" stroke="#24423f" />
      <rect x="10" y="10" width="92" height="360" rx="20" fill="#0a1716" stroke="#1b3331" />
      {[0, 1, 2, 3, 4, 5].map(i => <rect key={i} x="30" y={48 + i * 44} width="52" height="28" rx="8" fill={i === 0 ? '#2ee6c1' : '#122624'} opacity={i === 0 ? .9 : 1} />)}
      {[0, 1, 2].map(i => <g key={i}><rect x={122 + i * 128} y="30" width="114" height="64" rx="12" fill="#0f2422" stroke="#1b3331" /><rect x={136 + i * 128} y="46" width="50" height="7" rx="3" fill="#2a4a46" /><rect x={136 + i * 128} y="62" width={30 + i * 12} height="16" rx="4" fill={['#2ee6c1', '#ff5d6c', '#36d69a'][i]} opacity=".85" /></g>)}
      <rect x="122" y="110" width="242" height="150" rx="12" fill="#0f2422" stroke="#1b3331" />
      <path className="ha-draw" d="M136 232 C170 220 182 160 214 170 S260 230 290 190 S330 130 350 140" fill="none" stroke="url(#ha-line)" strokeWidth="3" />
      <path className="ha-draw d2" d="M136 244 C176 240 196 214 226 220 S280 236 300 222 S336 206 350 210" fill="none" stroke="#f5a524" strokeWidth="2" strokeDasharray="6 5" opacity=".8" />
      <rect x="378" y="110" width="114" height="150" rx="12" fill="#0f2422" stroke="#1b3331" />
      <circle cx="435" cy="180" r="40" fill="none" stroke="#1b3331" strokeWidth="14" />
      <circle className="ha-spin" cx="435" cy="180" r="40" fill="none" stroke="#2ee6c1" strokeWidth="14" strokeDasharray="150 260" transform="rotate(-90 435 180)" />
      <rect x="122" y="276" width="370" height="78" rx="12" fill="#0f2422" stroke="#1b3331" />
      {[0, 1, 2].map(i => <g key={i}><circle cx="142" cy={296 + i * 20} r="4" fill={['#ff5d6c', '#2ee6c1', '#36d69a'][i]} /><rect x="156" y={292 + i * 20} width={220 - i * 40} height="7" rx="3" fill="#2a4a46" /></g>)}
      <g className="ha-badge"><rect x="372" y="290" width="104" height="30" rx="15" fill="#3a2a0c" stroke="#f5a524" /><text x="424" y="310" textAnchor="middle" fill="#ffd28a" style={{ fontSize: 12, fontWeight: 600 }}>Approve?</text></g>
    </svg>
  </div>;
}

const CAPABILITIES = [
  ['alert', 'Threat detection', 'Wazuh alerts are streamed through Kafka, normalised, de-duplicated and scored by a detection engine that maps MITRE ATT&CK techniques, correlates multi-stage attacks and flags anomalies with an Isolation Forest model.'],
  ['brain', 'AI investigation', 'A LangGraph orchestrator backed by a local Ollama model plans each incident and dispatches specialised agents, falling back to deterministic rules if the model is unavailable.'],
  ['response', 'Automated response', 'Response and containment agents block IPs, isolate hosts, disable accounts and stop processes on the lab machines, then verify the change actually stuck.'],
  ['analyst', 'Human approval', 'Risky actions pause until an analyst approves or rejects them. Each decision is tied to the exact stored action, expires, and cannot be replayed.'],
  ['learning', 'Continuous learning', 'Closed incidents are embedded and stored in ChromaDB, retrieved for similar future attacks, and turned into post-mortems and rule-tuning suggestions.'],
  ['heart', 'Self-healing', 'A watchdog restarts failed containers and agents, failed messages land in a dead-letter queue, and every recovery is logged with its duration.'],
];
const FEATURES = [
  ['incidents', 'Live incident queue', 'Refreshes every 10 seconds with filters, sorting and incident ownership.'],
  ['agents', 'Agent health', 'Heartbeats, current work and failures for every agent.'],
  ['search', 'Threat intelligence', 'VirusTotal and MISP reputation, Wazuh indexer timelines and lateral-movement checks.'],
  ['verification', 'Response verification', 'Each change is re-checked immediately, after 5 and after 15 minutes, and re-applied if undone.'],
  ['notification', 'Case and chat hand-off', 'TheHive cases and Slack messages with a link back to the decision.'],
  ['download', 'PDF incident reports', 'One click produces a complete report: timeline, findings, actions and learning.'],
  ['metrics', 'MTTD, MTTR and false-alarm rate', 'Measured per incident and charted over time.'],
  ['users', 'Roles and audit trail', 'Administrator, analyst and viewer roles; sign-ins and decisions are audited.'],
];
const FLOW = [
  ['alert', 'Threat detection', 'Wazuh agents raise alerts on the monitored machines.'],
  ['system', 'Alert normalisation', 'Alerts become one common event format and duplicates are dropped.'],
  ['database', 'Enrichment', 'GeoIP, asset importance, Active Directory user context and MITRE hints are added.'],
  ['brain', 'AI investigation', 'The orchestrator plans; triage and investigation agents gather evidence.'],
  ['triage', 'Risk assessment', 'Severity, blast radius and false-alarm likelihood decide what happens next.'],
  ['analyst', 'Analyst approval', 'High-risk actions wait for a person to approve or reject them.'],
  ['containment', 'Response and containment', 'Approved actions run on the affected machines and are verified.'],
  ['learning', 'Continuous learning', 'The outcome is embedded, stored and reused for the next incident.'],
];
const AGENTS = [
  ['brain', 'Orchestrator', 'LangGraph ReAct planner using a local Ollama model. Builds the task plan, asks for approval when needed and tracks every step.'],
  ['triage', 'Triage agent', 'Confirms severity from asset value, user privilege and attack stages; estimates blast radius and false-alarm probability.'],
  ['investigation', 'Investigation agent', 'Checks VirusTotal and MISP, rebuilds the attack timeline from the Wazuh indexer and looks for lateral movement.'],
  ['response', 'Response agent', 'Blocks the attacking IP, isolates the host, disables the account or stops the process on the attacked machine.'],
  ['containment', 'Containment agent', 'Blocks the attacker on every monitored machine so the attack cannot move sideways.'],
  ['notification', 'Notification agent', 'Writes the analyst report, opens a TheHive case and posts to Slack.'],
  ['learning', 'Learning agent', 'Learns from closed incidents: metrics, post-mortems, rule-tuning suggestions and ChromaDB memories.'],
  ['heart', 'Watchdog', 'Self-healing supervisor that restarts failed services and records each recovery.'],
];

export default function Landing({ session }) {
  useEffect(() => { document.title = 'PROTEGO – Agentic Security Operations'; }, []);
  return <div className="site">
    <div className="cyber-bg" aria-hidden="true"><div className="grid-lines" /><div className="orb o1" /><div className="orb o2" /><div className="scan" /></div>
    <SiteNav session={session} />
    <main id="top">
      <section className="hero">
        <div className="hero-copy">
          <span className="eyebrow enter" style={{ '--d': '0ms' }}><Icon name="shield" size={14} /> Agentic SOAR platform</span>
          <h1 className="enter" style={{ '--d': '80ms' }}>Intelligent Security Operations. <span className="grad">Autonomous Response.</span> Human-Controlled Decisions.</h1>
          <p className="lead enter" style={{ '--d': '160ms' }}>PROTEGO is an agentic Security Operations platform that combines intelligent threat detection, AI-powered investigation, automated response, continuous learning, and human-in-the-loop approval to streamline modern security operations.</p>
          <div className="hero-cta enter" style={{ '--d': '240ms' }}>
            <a className="btn primary lg" href={session?.user ? '#/dashboard' : session?.signup === 'off' ? '#/signin' : '#/signup'}>{session?.user ? 'Open dashboard' : 'Get started'} <Icon name="arrow" size={16} /></a>
            <button className="btn ghost lg" onClick={() => scrollTo('platform')}>Explore platform</button>
          </div>
          <ul className="hero-points enter" style={{ '--d': '320ms' }}>
            <li><Icon name="check" size={15} /> Six specialised agents plus an LLM orchestrator</li>
            <li><Icon name="check" size={15} /> Nothing risky runs without an analyst</li>
            <li><Icon name="check" size={15} /> Runs on one host with Docker Compose</li>
          </ul>
        </div>
        <div className="enter" style={{ '--d': '200ms' }}><HeroArt /></div>
      </section>

      <section id="platform" className="sec">
        <Reveal className="sec-h"><span className="eyebrow">Platform overview</span><h2>One pipeline from alert to lesson learned</h2><p>PROTEGO connects detection, investigation, response, approval and learning so analysts spend their time on decisions instead of copy-and-paste.</p></Reveal>
        <div className="cap-grid">{CAPABILITIES.map(([i, t, d], n) => <Reveal key={t} className="cap" delay={n * 60}><span className="cap-ico"><Icon name={i} size={22} /></span><h3>{t}</h3><p>{d}</p></Reveal>)}</div>
      </section>

      <section id="features" className="sec">
        <Reveal className="sec-h"><span className="eyebrow">Features</span><h2>Built for the analyst on shift</h2></Reveal>
        <div className="feat-grid">{FEATURES.map(([i, t, d], n) => <Reveal key={t} className="feat" delay={n * 40}><Icon name={i} size={20} /><div><b>{t}</b><p>{d}</p></div></Reveal>)}</div>
      </section>

      <section id="how" className="sec">
        <Reveal className="sec-h"><span className="eyebrow">How it works</span><h2>Eight steps, every incident</h2><p>Each step is a real service in the PROTEGO stack. The orchestrator records why it chose each step, and the dashboard shows it live.</p></Reveal>
        <Reveal as="ol" className="flow-steps">{FLOW.map(([i, t, d], n) => <li key={t} style={{ '--i': n }}>
          <span className="fs-ico"><Icon name={i} size={20} /></span><span className="fs-n">{String(n + 1).padStart(2, '0')}</span><b>{t}</b><p>{d}</p></li>)}</Reveal>
      </section>

      <section id="architecture" className="sec">
        <Reveal className="sec-h"><span className="eyebrow">Agentic architecture</span><h2>Specialised agents, one accountable orchestrator</h2><p>Agents communicate through Kafka topics and report heartbeats to Redis. Each one does one job and records what it did.</p></Reveal>
        <Reveal className="arch">
          <div className="arch-hub"><Icon name="brain" size={28} /><b>Orchestrator</b><small>LangGraph · Ollama</small></div>
          <div className="arch-ring">{AGENTS.slice(1).map(([i, t, d], n) => <div key={t} className="arch-node" style={{ '--n': n }}><span><Icon name={i} size={18} /></span><b>{t}</b><p>{d}</p></div>)}</div>
        </Reveal>
        <Reveal className="stack-row">{['Wazuh', 'Kafka', 'Redis', 'PostgreSQL', 'ChromaDB', 'Ollama', 'LangGraph', 'FastAPI', 'React', 'TheHive', 'Slack', 'MISP', 'VirusTotal'].map(s => <span key={s}>{s}</span>)}</Reveal>
      </section>

      <section className="sec split">
        <Reveal className="split-copy"><span className="eyebrow">Human in the loop</span><h2>Autonomy where it is safe. A person where it matters.</h2>
          <p>When triage decides an action is too risky to run alone, the workflow pauses before any machine is changed. The analyst sees exactly what will run, why, and what the agents found.</p>
          <ul className="ticks-list">
            <li><Icon name="check" size={15} /> Approve or reject from the dashboard, linked from Slack and TheHive</li>
            <li><Icon name="check" size={15} /> Each decision is bound to a hash of the exact stored action</li>
            <li><Icon name="check" size={15} /> Requests expire, cannot be decided twice and are escalated if ignored</li>
            <li><Icon name="check" size={15} /> Only signed-in analysts and administrators can decide</li>
          </ul></Reveal>
        <Reveal className="hitl-card" delay={100}>
          <div className="hitl-row"><span className="chip warn">Waiting for analyst</span><span className="muted small">example</span></div>
          <b>Block attacking IP and isolate host</b>
          <p className="small muted">Response and containment stay on hold until a decision is made.</p>
          <div className="hitl-btns"><span className="btn danger">Reject</span><span className="btn primary">Approve</span></div>
        </Reveal>
      </section>

      <section className="sec split rev">
        <Reveal className="split-copy"><span className="eyebrow">Continuous learning</span><h2>Every closed incident makes the next one faster</h2>
          <p>The learning agent records detection and response times, writes a post-mortem and suggests rule changes. Each incident is embedded with the all-MiniLM-L6-v2 sentence model and stored in ChromaDB.</p>
          <p>When a new incident arrives, the orchestrator retrieves similar past incidents and known false-alarm patterns before it plans. Every step is visible on the Learning page.</p></Reveal>
        <Reveal className="learn-art" delay={100} aria-hidden="true">
          {['Closed incident', 'Embedding', 'ChromaDB', 'Retrieval', 'Better plan'].map((t, n) => <div key={t} className="la-step" style={{ '--i': n }}><span>{n + 1}</span>{t}</div>)}
        </Reveal>
      </section>

      <section className="sec">
        <Reveal className="cta"><h2>See your incidents the way PROTEGO sees them</h2><p>Sign in to the live dashboard, or request an account. An administrator activates new accounts before they can see incident data.</p>
          <div className="hero-cta"><a className="btn primary lg" href={session?.user ? '#/dashboard' : '#/signin'}>{session?.user ? 'Open dashboard' : 'Sign in'}</a>{!session?.user && session?.signup !== 'off' && <a className="btn ghost lg" href="#/signup">Request an account</a>}</div></Reveal>
      </section>
    </main>
    <footer id="about" className="site-foot">
      <div className="foot-brand"><a className="brand" href="#/"><img src="/static/logo.svg" alt="" /><span>PROTEGO<small>Agentic SOAR</small></span></a>
        <p className="muted small">A self-healing agentic SOAR platform built as a final-year project. It runs on a single host and protects a lab network of virtual machines.</p></div>
      <div><b>Platform</b>{SECTIONS.slice(0, 4).map(([id, t]) => <button key={id} className="nav-link" onClick={() => scrollTo(id)}>{t}</button>)}</div>
      <div><b>Access</b><a href="#/signin">Sign in</a>{session?.signup !== 'off' && <a href="#/signup">Request an account</a>}<a href="#/dashboard">Dashboard</a></div>
      <p className="foot-note muted small">PROTEGO · Academic project · Third-party names belong to their owners and indicate integrations only.</p>
    </footer>
  </div>;
}
