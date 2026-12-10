// Product tour: the real dashboard components (Stats, Card, Feed, charts,
// chips) rendered with clearly labelled sample data. Nothing here is live.
import { useMemo, useState } from 'react';
import { Icon } from '../ui/icons.jsx';
import { Stats, Card, Feed, Chip, Sev, TaskChip } from '../ui/ui.jsx';
import { SeverityChart, StackBar } from '../ui/charts.jsx';
import { SEV } from '../lib/api.js';
import { Reveal, SecHead } from './Sections.jsx';

const iso = min => new Date(Date.now() - min * 60000).toISOString().replace('Z', '');
const SHOWN = new Set(SEV.map(s => s[0]));

function OverviewTab() {
  const series = useMemo(() => {
    const crit = [0, 0, 1, 0, 0, 2, 1, 0, 0, 1, 0, 0], med = [1, 2, 1, 3, 2, 4, 2, 1, 3, 2, 1, 2], low = [2, 1, 3, 2, 4, 3, 2, 3, 1, 2, 3, 2];
    return crit.map((c, i) => ({ t: iso((11 - i) * 120), critical: c, medium: med[i], low: low[i], resolved: Math.max(0, c + med[i] + low[i] - 1) }));
  }, []);
  const events = useMemo(() => [
    { kind: 'incident', text: 'Sudo configuration modified', extra: 10, at: iso(2) },
    { kind: 'plan', text: 'Block source IP and isolate host; approval required.', at: iso(2) },
    { kind: 'action_ok', actor: 'investigation_agent', text: 'threat_intel_lookup', at: iso(3) },
    { kind: 'healing', actor: 'triage-agent', text: 'restarted', extra: 4.2, at: iso(18) },
    { kind: 'verify_ok', actor: 'block_ip', text: 'web-01', at: iso(26) },
  ], []);
  return <>
    <Stats items={[{ label: 'Platform health', value: 'Healthy', tone: 't-ok', dot: 'ok', lead: true }, { label: 'Open incidents', value: 7 }, { label: 'Critical and high', value: 2, tone: 't-bad' }, { label: 'Pending approvals', value: 1, tone: 't-warn' }]} />
    <div className="pt-grid">
      <Card title="Incidents over time" className="pt-chart"><SeverityChart series={series} size={7200} shown={SHOWN} height={250} /></Card>
      <Card title="Recent activity"><Feed events={events} /></Card>
    </div>
  </>;
}
function IncidentTab() {
  const steps = [['completed', 'Triage', 'Severity confirmed at 10; high-importance host'], ['completed', 'Investigation', 'Source IP has malicious reputation; no lateral movement'], ['pending', 'Response', 'Waiting for analyst approval'], ['pending', 'Containment', 'Waiting for analyst approval'], ['completed', 'Notification', 'Incident report written; Slack alert sent']];
  return <div className="pt-grid">
    <Card title={<span className="pt-inc"><Sev s={10} /> Sudo configuration modified after SSH brute force</span>} className="pt-wide">
      <div className="pt-tags"><Chip tone="warn">Waiting for analyst</Chip><Chip>T1110 Brute Force</Chip><Chip>T1548 Privilege Escalation</Chip><Chip>web-01</Chip><Chip>203.0.113.85</Chip></div>
      <div className="reason-card pt-reason"><b><Icon name="brain" size={14} /> Why the orchestrator chose this plan</b>
        <p>Repeated SSH failures were followed by a successful login and a sudoers change on a high-importance server. The source is known malicious. Blocking it and isolating the host stops further access.</p></div>
    </Card>
    <Card title="Agent tasks"><ul className="pt-tasks">{steps.map(([s, a, d]) => <li key={a}><div><b>{a}</b><small>{d}</small></div><TaskChip s={s} /></li>)}</ul></Card>
  </div>;
}
function ApprovalTab() {
  return <div className="pt-grid">
    <Card title="Decision needed" className="pt-wide approve-card">
      <div className="pt-inc"><Sev s={10} /><b>Sudo configuration modified after SSH brute force</b></div>
      <dl className="pt-dl"><dt>Why approval</dt><dd>Confirmed severity 10 (approval needed at 9 or above)</dd><dt>Response</dt><dd>block_ip 203.0.113.85 · isolate_host web-01</dd><dt>Containment</dt><dd>block_ip 203.0.113.85 on every monitored VM</dd><dt>Expires</dt><dd>in 14 minutes, then escalates</dd></dl>
      <div className="pt-btns"><span className="btn danger">Reject</span><span className="btn primary">Approve</span></div>
    </Card>
    <Card title="Safeguards"><ul className="pt-list">
      <li><Icon name="shield" size={14} /> Signed in analysts and admins only</li>
      <li><Icon name="check" size={14} /> Bound to the exact action shown</li>
      <li><Icon name="close" size={14} /> One decision; replays refused</li>
      <li><Icon name="audit" size={14} /> Every decision audited</li></ul></Card>
  </div>;
}
function AgentsTab() {
  const agents = [['triage', 'Triage', 'Online'], ['investigation', 'Investigation', 'Working'], ['response', 'Response', 'Online'], ['containment', 'Containment', 'Online'], ['notification', 'Notification', 'Online'], ['learning', 'Learning', 'Working']];
  return <div className="pt-grid">
    <Card title="Agent health" className="pt-wide"><div className="pt-agents">{agents.map(([i, n, s]) => <div key={n} className="al-row"><Icon name={i} size={16} /><b>{n}</b><Chip tone={s === 'Working' ? 'run' : 'ok'}>{s}</Chip></div>)}</div></Card>
    <Card title="Task outcomes"><StackBar parts={[['completed', 'Completed', 'var(--ok)', 46], ['held', 'Stopped by approval', 'var(--violet)', 6], ['failed', 'Failed', 'var(--bad)', 2], ['skipped', 'Skipped for safety', '#8a8f94', 3]]} /></Card>
  </div>;
}
function LearningTab() {
  const events = useMemo(() => [
    { kind: 'learn_ok', text: 'learned', extra: 'post-mortem written', at: iso(5) },
    { kind: 'learn_ok', text: 'embedding_indexed', extra: 'incident memory', at: iso(5) },
    { kind: 'learn_ok', text: 'retrieval', extra: '3 similar incidents', at: iso(9) },
    { kind: 'learn_ok', text: 'fp_pattern_stored', extra: 'scheduled backup job', at: iso(40) },
  ], []);
  return <>
    <Stats items={[{ label: 'Incidents learned', value: 24 }, { label: 'Stored embeddings', value: 24 }, { label: 'False-alarm patterns', value: 5 }, { label: 'Rule suggestions', value: 3 }]} />
    <div className="pt-grid"><Card title="Learning activity" className="pt-wide"><Feed events={events} /></Card>
      <Card title="Rule-tuning suggestion"><p className="small">Raise the threshold for “package installed” on db-02: four recent alerts were closed as false alarms.</p></Card></div>
  </>;
}
const TABS = [['dashboard', 'Overview', OverviewTab], ['incidents', 'Incident investigation', IncidentTab], ['analyst', 'Analyst approval', ApprovalTab], ['agents', 'Agent monitoring', AgentsTab], ['learning', 'Learning activity', LearningTab]];

export default function ProductTour() {
  const [t, setT] = useState(0);
  const T = TABS[t][2];
  return <section id="product" className="lp-sec">
    <SecHead eyebrow="Product" title={<>One workspace for <span className="hl">the whole response.</span></>} sub="The dashboard your analysts use every day, shown here with sample data." center />
    <Reveal className="pt">
      <div className="pt-tabs" role="tablist" aria-label="Dashboard views">{TABS.map(([i, n], k) => <button key={n} role="tab" aria-selected={k === t} className={k === t ? 'on' : ''} onClick={() => setT(k)}><Icon name={i} size={15} />{n}</button>)}</div>
      <div className="pt-frame">
        <div className="hd-bar"><i /><i /><i /><span>PROTEGO · {TABS[t][1]}</span><em>Illustrative preview · sample data</em></div>
        <div className="pt-body" role="tabpanel" key={t}><T /></div>
      </div>
    </Reveal>
  </section>;
}
