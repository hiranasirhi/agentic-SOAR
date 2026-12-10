// Hero product window: an incident moving through PROTEGO, step by step.
// Illustrative only. Sample data, labelled as such on screen.
import { useEffect, useState } from 'react';
import { Icon } from '../ui/icons.jsx';
import { reducedMotion } from '../lib/hooks.js';

const STEPS = [
  ['alert', 'Detected', 'Wazuh alert correlated into an incident', 'warn'],
  ['triage', 'Triage', 'Severity confirmed 10 · blast radius high', 'run'],
  ['investigation', 'Investigation', 'Source IP flagged by threat intel', 'run'],
  ['brain', 'Recommendation', 'Block 203.0.113.85 · isolate web-01', 'run'],
  ['analyst', 'Analyst approval', 'Approved by analyst', 'ok'],
  ['response', 'Response', 'IP blocked · host isolated', 'ok'],
  ['verification', 'Verification', 'T+0 check passed · re-check at T+5', 'ok'],
];
const AGENTS = ['triage', 'investigation', 'response', 'containment', 'notification', 'learning'];
const ACTIVE = [null, 'triage', 'investigation', null, null, 'response', null];

export default function HeroDemo() {
  // Phase 5 holds the approval step in "waiting"; the last phases hold the result.
  const [n, setN] = useState(reducedMotion() ? 99 : 1);
  useEffect(() => {
    if (reducedMotion()) return;
    const t = setInterval(() => setN(x => x >= STEPS.length + 4 ? 1 : x + 1), 1500);
    return () => clearInterval(t);
  }, []);
  const waiting = n === 5, shown = n <= 5 ? n : Math.min(n - 1, STEPS.length);
  const risk = Math.min(1, shown / 2);
  return <div className="hd" aria-label="Illustrative PROTEGO incident view with sample data" role="img">
    <div className="hd-bar"><i /><i /><i /><span>PROTEGO · Incident</span><em>Illustrative preview · sample data</em></div>
    <div className="hd-body">
      <aside className="hd-side">{['dashboard', 'incidents', 'analyst', 'agents', 'learning', 'system'].map((i, k) => <span key={i} className={k === 1 ? 'on' : ''}><Icon name={i} size={15} /></span>)}</aside>
      <div className="hd-main">
        <div className="hd-head">
          <span className="sev critical">10</span>
          <div><b>SSH brute force followed by sudo misuse</b><small>203.0.113.85 → web-01 · T1110 Brute Force</small></div>
          <span className={`chip ${shown >= 7 ? 'ok' : waiting ? 'warn' : 'run'}`}>{shown >= 7 ? 'Contained' : waiting ? 'Waiting for analyst' : 'Agents working'}</span>
        </div>
        <div className="hd-grid">
          <div className="hd-panel">
            <h4>Risk</h4>
            <div className="hd-risk"><div style={{ width: `${risk * 100}%` }} /></div>
            <dl className="hd-dl"><dt>Asset</dt><dd>high importance</dd><dt>Attack stages</dt><dd>{shown > 1 ? 'Access → Escalation' : '…'}</dd><dt>Approval</dt><dd>{shown > 3 ? 'required (severity ≥ 9)' : '…'}</dd></dl>
            <h4>Agents</h4>
            <div className="hd-agents">{AGENTS.map(a => <span key={a} className={(!waiting && ACTIVE[shown - 1] === a) || (a === 'containment' && shown === 6) ? 'on' : ''} title={a}><Icon name={a} size={14} /></span>)}</div>
          </div>
          <ol className="hd-steps">{STEPS.slice(0, shown).map(([i, t, d, tone], k) => {
            const pend = k === 4 && waiting;
            return <li key={t} className={`${k === shown - 1 ? 'new' : ''}`}>
              <span className={`hd-dot ${pend ? 'warn' : tone}`}><Icon name={i} size={13} /></span>
              <div><b>{t}</b><small>{pend ? 'Waiting for an analyst decision' : d}</small></div>
              {pend && <span className="hd-btns"><em>Reject</em><em className="on">Approve</em></span>}
            </li>;
          })}</ol>
        </div>
      </div>
    </div>
  </div>;
}
