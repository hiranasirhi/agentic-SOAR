// Public website sections. Everything shown reflects components that exist in
// this repository; visuals use sample data and say so.
import { useEffect, useState } from 'react';
import { Icon } from '../ui/icons.jsx';
import { useReveal, reducedMotion } from '../lib/hooks.js';

export function Reveal({ as: Tag = 'div', className = '', children, delay = 0, ...rest }) {
  const ref = useReveal();
  return <Tag ref={ref} className={`reveal ${className}`} style={{ transitionDelay: `${delay}ms` }} {...rest}>{children}</Tag>;
}
const Sample = () => <span className="lp-sample">Sample data</span>;
export function SecHead({ eyebrow, title, sub, center }) {
  return <Reveal className={`lp-head ${center ? 'center' : ''}`}>{eyebrow && <span className="eyebrow">{eyebrow}</span>}<h2>{title}</h2>{sub && <p>{sub}</p>}</Reveal>;
}

// ------------------------------------------------------------ capability visuals
function VDetect() {
  const rows = [['Multiple failed SSH logins', 5, 'web-01'], ['Successful SSH login after failures', 8, 'web-01'], ['Sudo configuration modified', 10, 'web-01'], ['Package installed', 3, 'db-02'], ['Port scan detected', 6, 'dc-01']];
  return <div className="lp-vis"><Sample />
    <div className="v-title"><Icon name="alert" size={15} /> Alert stream</div>
    <ul className="v-alerts">{rows.map(([t, s, h], i) => <li key={t} className={i < 3 ? 'corr' : ''} style={{ '--i': i }}><span className={`sev ${s >= 9 ? 'critical' : s >= 4 ? 'medium' : 'low'}`}>{s}</span><span>{t}</span><small>{h}</small></li>)}</ul>
    <div className="v-merge"><Icon name="arrow" size={14} /> 3 alerts correlated</div>
    <div className="v-incident"><span className="sev critical">10</span><div><b>Incident · Credential access → privilege escalation</b><small>MITRE T1110 → T1548 · anomaly detected</small></div></div>
  </div>;
}
function VInvestigate() {
  const ev = [['VirusTotal', 'malicious reputation', 'bad'], ['MISP', 'known indicator', 'bad'], ['Wazuh indexer', 'attack timeline rebuilt', 'run'], ['Lateral movement', 'none found', 'ok']];
  return <div className="lp-vis"><Sample />
    <div className="v-title"><Icon name="investigation" size={15} /> Investigation</div>
    <ul className="v-evidence">{ev.map(([k, v, t], i) => <li key={k} style={{ '--i': i }}><Icon name="check" size={14} /><b>{k}</b><span className={`chip ${t}`}>{v}</span></li>)}</ul>
    <div className="v-reason"><div className="v-reason-h"><Icon name="brain" size={14} /> Orchestrator reasoning <span className="chip run">local LLM</span></div>
      <p>“Brute-force access followed by privilege escalation on a high-importance host. Block the source and isolate the host; analyst approval required.”</p></div>
  </div>;
}
function VGovern() {
  const rows = [['triage', 'Triage', 'auto'], ['investigation', 'Investigation', 'auto'], ['response', 'Response', 'gate'], ['containment', 'Containment', 'gate'], ['notification', 'Notification', 'auto']];
  return <div className="lp-vis">
    <div className="v-title"><Icon name="shield" size={15} /> Response policy</div>
    <ul className="v-policy">{rows.map(([i, t, m]) => <li key={t}><Icon name={i} size={15} /><b>{t}</b>{m === 'auto' ? <span className="chip ok">Runs automatically</span> : <span className="chip warn">Approval when severity ≥ 9 or triage escalates</span>}</li>)}</ul>
    <p className="v-foot">Each decision is bound to the exact proposed action, expires, and cannot be replayed.</p>
  </div>;
}
function VLearn() {
  const bars = [.62, .35, .8, .22, .55, .9, .41, .68, .3, .74, .5, .18, .86, .44, .6, .27];
  return <div className="lp-vis"><Sample />
    <div className="v-learn">
      <div className="vl-node"><Icon name="incidents" size={18} /><b>Closed incident</b><small>outcome + post-mortem</small></div>
      <div className="vl-arrow" />
      <div className="vl-node"><div className="vl-vec">{bars.map((b, i) => <i key={i} style={{ height: `${b * 100}%`, '--i': i }} />)}</div><b>Embedding</b><small>384-dimension vector</small></div>
      <div className="vl-arrow" />
      <div className="vl-node"><Icon name="database" size={18} /><b>ChromaDB</b><small>incident memory</small></div>
    </div>
    <div className="v-retrieve"><Icon name="search" size={14} /> Next incident: similar past cases and known false alarms retrieved before planning</div>
  </div>;
}
function VHeal() {
  const svc = [['kafka', 'ok'], ['orchestrator', 'heal'], ['triage-agent', 'ok'], ['postgres', 'ok'], ['verification', 'ok']];
  return <div className="lp-vis"><Sample />
    <div className="v-title"><Icon name="heart" size={15} /> Watchdog</div>
    <ul className="v-svc">{svc.map(([n, s]) => <li key={n} className={s}><span className="vs-dot" /><b>{n}</b><span className="vs-state" /></li>)}</ul>
    <div className="v-log"><Icon name="refresh" size={14} /> orchestrator stopped → restarted automatically · recovery logged</div>
  </div>;
}
const CAPS = [
  ['Intelligent threat detection', 'Wazuh alerts are normalised, enriched and scored. Related alerts are correlated into one prioritised incident, with MITRE ATT&CK mapping and anomaly scoring.', VDetect],
  ['AI-powered investigation', 'Specialised agents gather threat intelligence and rebuild the attack timeline, while a local LLM plans the response and records why.', VInvestigate],
  ['Human-governed response', 'Routine work runs on its own. Response and containment wait for an analyst when the risk is high.', VGovern],
  ['Continuous learning', 'Closed incidents become embeddings in ChromaDB, post-mortems and rule-tuning suggestions that inform the next investigation.', VLearn],
  ['Self-healing infrastructure', 'A watchdog monitors every container, restarts failed services and logs each recovery. Messages that fail land in a dead-letter queue.', VHeal],
];
export function Capabilities() {
  return <section id="capabilities" className="lp-sec">
    <SecHead eyebrow="Capabilities" title={<>Five capabilities. <span className="hl">One response loop.</span></>} center />
    <div className="lp-rows">{CAPS.map(([t, d, V], i) => <Reveal key={t} className={`lp-row ${i % 2 ? 'rev' : ''}`}>
      <div className="lp-row-copy"><span className="lp-num">{String(i + 1).padStart(2, '0')}</span><h3>{t}</h3><p>{d}</p></div>
      <div className="lp-row-vis"><V /></div>
    </Reveal>)}</div>
  </section>;
}

// ------------------------------------------------------------ workflow
const FLOW = [
  ['alert', 'Detect', 'Security alerts enter the platform from Wazuh and are normalised, enriched and scored.'],
  ['search', 'Investigate', 'Triage and investigation agents confirm severity and gather evidence.'],
  ['brain', 'Recommend', 'The orchestrator proposes a response plan and records its reasoning.'],
  ['analyst', 'Approve', 'High-risk actions pause until an analyst approves or rejects them.'],
  ['response', 'Respond', 'Approved actions block the IP, isolate the host or disable the account.'],
  ['verification', 'Verify', 'Each change is re-checked immediately, after 5 and after 15 minutes.'],
  ['learning', 'Learn', 'The outcome is embedded and stored, so the next plan starts smarter.'],
];
export function Workflow() {
  const [on, setOn] = useState(0), [hold, setHold] = useState(false);
  useEffect(() => { if (reducedMotion() || hold) return; const t = setInterval(() => setOn(i => (i + 1) % FLOW.length), 2400); return () => clearInterval(t); }, [hold]);
  const pick = n => { setOn(n); setHold(true); };
  return <section id="how" className="lp-sec">
    <SecHead eyebrow="How it works" title={<>From alert to lesson learned, <span className="hl">in seven steps.</span></>} center />
    <Reveal className="wf2" onMouseLeave={() => setHold(false)}>
      <div className="wf2-track"><div className="wf2-fill" style={{ width: `${on / (FLOW.length - 1) * 100}%` }} /><span className="wf2-run" /></div>
      <ol>{FLOW.map(([i, t], n) => <li key={t} className={n === on ? 'on' : n < on ? 'done' : ''}>
        <button onMouseEnter={() => pick(n)} onFocus={() => pick(n)} onClick={() => pick(n)} aria-pressed={n === on}>
          <span className="wf2-ico"><Icon name={i} size={22} /></span><small>{String(n + 1).padStart(2, '0')}</small><b>{t}</b></button></li>)}</ol>
      <div className="wf2-card" key={on}><span className="wf2-ico sm"><Icon name={FLOW[on][0]} size={18} /></span><div><b>{FLOW[on][1]}</b><p>{FLOW[on][2]}</p></div></div>
    </Reveal>
  </section>;
}

// ------------------------------------------------------------ architecture
const ARCH = [
  ['Sources', [['shield', 'Wazuh agents', 'on monitored VMs']]],
  ['Pipeline', [['plug', 'Wazuh poller'], ['system', 'Kafka streams'], ['refresh', 'Normaliser', 'de-duplication'], ['database', 'Enricher', 'GeoIP · assets · AD'], ['alert', 'Detection engine', 'MITRE · anomaly · correlation']]],
  ['Orchestration', null],
  ['Agents', [['triage', 'Triage'], ['investigation', 'Investigation'], ['response', 'Response'], ['containment', 'Containment'], ['notification', 'Notification'], ['learning', 'Learning']]],
  ['Integrations', [['search', 'VirusTotal · MISP', 'threat intel'], ['incidents', 'Wazuh indexer', 'attack timeline'], ['response', 'UFW over SSH · Wazuh active response · AD', 'response actions'], ['notification', 'TheHive · Slack', 'cases and alerts']]],
];
export function Architecture() {
  return <section id="platform" className="lp-sec">
    <SecHead eyebrow="Platform" title={<>An agentic architecture, <span className="hl">not a dashboard with a chatbot.</span></>} sub="Specialised agents, coordinated by an orchestrator that plans with a local LLM and remembers past incidents." center />
    <Reveal className="arch2">
      {ARCH.map(([col, items], c) => <div key={col} className={`arch2-col ${items ? '' : 'core'}`} style={{ '--c': c }}>
        <span className="arch2-label">{col}</span>
        {items ? items.map(([i, t, s]) => <div key={t} className="arch2-item"><Icon name={i} size={15} /><div><b>{t}</b>{s && <small>{s}</small>}</div></div>)
          : <>
            <div className="arch2-core"><span className="arch2-core-ico"><Icon name="brain" size={26} /></span><b>Orchestrator</b><small>LangGraph planner</small>
              <div className="arch2-sub"><span><Icon name="agents" size={13} /> Ollama · local LLM</span><span><Icon name="vector" size={13} /> ChromaDB memory</span></div></div>
            <div className="arch2-analyst"><Icon name="analyst" size={16} /><div><b>Analyst</b><small>approves gated actions in the dashboard</small></div></div>
          </>}
      </div>)}
      <div className="arch2-base">
        <span><Icon name="verification" size={14} /> Verification · T+0 / T+5 / T+15</span>
        <span><Icon name="heart" size={14} /> Watchdog self-healing</span>
        <span><Icon name="database" size={14} /> PostgreSQL + Redis state</span>
        <span><Icon name="refresh" size={14} /> Dead-letter queue</span>
      </div>
    </Reveal>
  </section>;
}

// ------------------------------------------------------------ human in the loop
export function HumanLoop() {
  const [d, setD] = useState(null);
  return <section id="oversight" className="lp-sec">
    <div className="lp-split">
      <Reveal className="lp-split-copy">
        <span className="eyebrow">Human in the loop</span>
        <h2>Intelligent automation, <span className="hl">with human oversight where it matters.</span></h2>
        <ul className="lp-ticks">
          <li><Icon name="check" size={16} /> Triage, investigation and notification run automatically.</li>
          <li><Icon name="check" size={16} /> Response and containment wait for an analyst when severity is 9 or above, or when triage escalates.</li>
          <li><Icon name="check" size={16} /> Approvals expire, are escalated if ignored, and only release the exact action shown.</li>
        </ul>
      </Reveal>
      <Reveal className="hitl2" delay={120}>
        <div className="hitl2-top"><span className="lp-sample">Interactive demo · sample incident</span></div>
        <div className="hitl2-head"><span className="sev critical">10</span><div><b>Sudo configuration modified after SSH brute force</b><small>203.0.113.85 → web-01 · T1548 Privilege Escalation</small></div></div>
        <div className="hitl2-why"><Icon name="shield" size={14} /> Approval required: confirmed severity 10 (≥ 9)</div>
        <h4>Proposed actions</h4>
        <ul className="hitl2-acts"><li><Icon name="response" size={14} /> Response · block 203.0.113.85, isolate web-01</li><li><Icon name="containment" size={14} /> Containment · block 203.0.113.85 on every VM</li></ul>
        {d ? <div className={`hitl2-result ${d}`}>
          <Icon name={d === 'ok' ? 'check' : 'close'} size={16} />
          <div><b>{d === 'ok' ? 'Approved. Actions released.' : 'Rejected. Nothing was executed.'}</b><small>{d === 'ok' ? 'Verification scheduled at T+0, T+5 and T+15.' : 'The incident report is still written and the case stays open.'}</small></div>
          <button className="link" onClick={() => setD(null)}>Reset</button></div>
          : <div className="hitl2-btns"><button className="btn danger" onClick={() => setD('bad')}>Reject</button><button className="btn primary" onClick={() => setD('ok')}>Approve</button></div>}
      </Reveal>
    </div>
  </section>;
}

// ------------------------------------------------------------ integrations
const STACK = [
  ['Detection', [['Wazuh', 'SIEM and agents']]],
  ['Pipeline', [['Kafka', 'event streaming'], ['Redis', 'heartbeats and state'], ['PostgreSQL', 'incidents and audit']]],
  ['AI', [['Ollama', 'local LLM'], ['LangGraph', 'agent orchestration'], ['ChromaDB', 'vector memory']]],
  ['Threat intel', [['VirusTotal', 'needs an API key', 1], ['MISP', 'needs your instance', 1]]],
  ['Response', [['Wazuh active response', 'host isolation', 0, 'WA'], ['UFW over SSH', 'IP blocking', 0, 'UF'], ['Active Directory', 'account disabling', 0, 'AD']]],
  ['Case and alerts', [['TheHive', 'needs a licence', 1], ['Slack', 'webhook alerts']]],
];
export function Integrations() {
  return <section id="integrations" className="lp-sec">
    <SecHead eyebrow="Integrations" title={<>Built on open tools <span className="hl">you can run yourself.</span></>} sub="These are the components PROTEGO connects to today." center />
    <Reveal className="stack2">{STACK.map(([g, items]) => <div key={g} className="stack2-g"><span>{g}</span>
      {items.map(([n, r, cfg, mono]) => <div key={n} className="stack2-i"><span className="stack2-mono">{mono ?? n[0]}</span><div><b>{n}</b><small className={cfg ? 'cfg' : ''}>{r}</small></div></div>)}</div>)}</Reveal>
  </section>;
}

// ------------------------------------------------------------ why
export function Why() {
  return <section id="why" className="lp-sec">
    <SecHead eyebrow="Why PROTEGO" title={<>What makes it <span className="hl">different.</span></>} center />
    <Reveal className="bento">
      <div className="b-tile b-big"><div className="b-orbit">{['triage', 'investigation', 'response', 'containment', 'notification', 'learning'].map((a, i) => <span key={a} style={{ '--i': i }}><Icon name={a} size={16} /></span>)}<em><Icon name="brain" size={22} /></em></div>
        <b>Specialised AI agents</b><p>Six agents with one job each, coordinated by an accountable orchestrator.</p></div>
      <div className="b-tile"><Icon name="agents" size={20} /><b>Local LLM</b><p>Plans run on Ollama. Alert data never leaves the host.</p></div>
      <div className="b-tile"><Icon name="analyst" size={20} /><b>Human-governed</b><p>Analysts decide on high-risk actions.</p></div>
      <div className="b-tile"><Icon name="verification" size={20} /><b>Verified actions</b><p>Changes are re-checked and re-applied if undone.</p></div>
      <div className="b-tile"><Icon name="learning" size={20} /><b>Continuous learning</b><p>Every incident improves the next plan.</p></div>
      <div className="b-tile"><Icon name="heart" size={20} /><b>Self-healing</b><p>The platform repairs its own services.</p></div>
      <div className="b-tile b-wide"><code>docker compose up -d</code><b>Open source and self-hostable</b><p>Runs on a single host with open components.</p></div>
    </Reveal>
  </section>;
}
