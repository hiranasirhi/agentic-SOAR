// Pieces shared by several dashboard pages.
import { useState } from 'react';
import { api, ago, when, date, secs, words, enc, taskMeta, isLLM } from '../lib/api.js';
import { useApp } from '../lib/hooks.js';
import { Chip, Sev, Time, Empty, IncLink, StatusChip, ApprovalChip, Dl } from '../ui/ui.jsx';

export function health(s) {
  const core = [], links = [];
  if (s.orchestrator?.status !== 'running') core.push('orchestrator');
  if (s.orchestrator?.status === 'running' && s.orchestrator?.kafka?.connected === false) core.push('Kafka');
  if (s.postgres?.state === 'down') core.push('database');
  if (!s.watchdog_alive) core.push('watchdog');
  if (s.pipeline?.heartbeat?.ok === false) core.push('pipeline');
  (s.agents || []).filter(a => !a.alive).forEach(a => core.push(`${a.agent} agent`));
  (s.dependencies?.items || []).filter(d => d.state === 'down' || d.state === 'degraded').forEach(d => links.push(d.name));
  const total = 5 + (s.agents || []).length + (s.dependencies?.items || []).length;
  const score = Math.max(0, 1 - (core.length + links.length * 0.5) / Math.max(total, 1));
  if (core.length) return { word: 'Degraded', tone: 't-bad', chip: 'bad', sub: `Problem: ${core.join(', ')}`, core, links, score };
  if (links.length) return { word: 'Attention', tone: 't-warn', chip: 'warn', sub: `${links.length} outside connection${links.length > 1 ? 's' : ''} not ready`, core, links, score };
  if (!s.dependencies?.checked_at) return { word: 'Checking', tone: 't-blue', chip: 'run', sub: 'Testing outside connections', core, links, score };
  return { word: 'Stable', tone: 't-ok', chip: 'ok', sub: 'No problems found', core, links, score };
}

// Online / Working / Warning / Failed, from the heartbeat and the latest task.
export function agentState(a, act) {
  if (!a?.alive) return ['Failed', 'bad', 'No heartbeat: the agent is not running or cannot reach Redis.'];
  const ttl = (a.heartbeat_age_seconds ?? 0) + (a.ttl_remaining_seconds ?? 0);
  const late = ttl && a.ttl_remaining_seconds !== null && a.ttl_remaining_seconds < ttl * 0.35;
  const lastFailed = act?.tasks?.find(t => t.agent === a.agent)?.state === 'failed';
  if (late) return ['Warning', 'warn', `Heartbeat is late (${secs(a.heartbeat_age_seconds)} old).`];
  if (lastFailed) return ['Warning', 'warn', 'Its most recent task failed.'];
  if (a.tasks_in_progress > 0 || act?.agents?.find(g => g.agent === a.agent)?.running?.length) return ['Working', 'run', 'Running a task now.'];
  return ['Online', 'ok', 'Heartbeat is current and the agent is idle.'];
}

export function PipelineFlow({ s }) {
  const c = s.pipeline_stages?.counts || {}, lag = s.pipeline?.lag || {};
  const ok = !!s.pipeline_stages?.stream?.connected, ag = s.agents || [];
  const alive = ag.filter(a => a.alive).length, orch = s.orchestrator?.status === 'running';
  const nodes = [
    ['Wazuh alerts', c['raw-alerts'], 'received', ok],
    ['Normalizer', c['normalized-events'], `${lag['raw-alerts:normalizer-group'] ?? '?'} waiting`, ok],
    ['Enricher', c['enriched-events'], `${lag['normalized-events:enricher-group'] ?? '?'} waiting`, ok],
    ['Detection', c['incidents'], 'became incidents', ok],
    ['LLM orchestrator', s.active_plans, 'plans running', orch],
    ['Agents', `${alive}/${ag.length}`, 'online', alive === ag.length],
    ['Self-healing', s.watchdog_alive ? 'On' : 'Off', 'watchdog', s.watchdog_alive],
  ];
  return <div className="flow">{nodes.map(([n, v, t, good]) => <div key={n} className={`node ${good ? '' : 'down'}`}><b>{n}</b><div className="n num">{v ?? '–'}</div><small>{t}</small></div>)}</div>;
}

export function AlertTable({ alerts, connected }) {
  if (!alerts.length) return connected ? <Empty title="No alerts yet">New Wazuh alerts show up here within seconds.</Empty> : <Empty title="Alert stream is not connected">Check Kafka in System Health.</Empty>;
  return <div className="scroll"><table><thead><tr><th>Level</th><th>Alert</th><th>Host</th><th>Source IP</th><th>User</th><th>Result</th><th>Time</th></tr></thead><tbody>
    {alerts.map((a, i) => <tr key={`${a.timestamp}-${i}`} className="row-in"><td><Sev s={a.severity} /></td><td className="grow">{a.rule_description ?? '–'}<div className="small muted">Rule {a.rule_id ?? '–'}{a.mitre_technique && ` · ${a.mitre_technique}`}</div></td><td>{a.hostname ?? '–'}</td><td className="mono">{a.source_ip ?? '–'}</td><td>{a.username ?? '–'}</td>
      <td>{a.incident_id ? <a href={`#/incident/${enc(a.incident_id)}`}>Became an incident</a> : <span className="muted">No incident</span>}</td><td><Time v={a.timestamp} /></td></tr>)}</tbody></table></div>;
}

export function Owner({ who }) {
  return who ? <span className="owner" title={`Owned by ${who}`}><span className="avatar xs">{who[0]}</span>{who}</span> : <span className="muted small">Unassigned</span>;
}

// Stored parameters, exactly; the action_hash ties the decision to them.
export function ActionList({ params }) {
  return (params?.actions ?? []).map((a, n) => {
    const q = a.parameters ?? {}, t = q.target, prim = q.primitives ?? [];
    return <div key={n} style={{ marginBottom: 10 }}><div className="controls"><b>{a.agent}</b>{prim.map(x => <Chip key={x} tone="warn">{words(x)}</Chip>)}</div>
      <Dl rows={[['Block IP', prim.some(x => x.startsWith('block_ip')) && (q.source_ip ?? 'none')], ['On machine', t && `${t.name} (${t.host})`],
        ['On machines', q.targets && (q.targets.map(x => `${x.name} (${x.host})`).join(', ') || 'none set up')],
        ['Account', prim.includes('disable_account') && (q.username ?? 'none')], ['Process', prim.includes('kill_process') && (q.process?.process_name || q.process?.pid || 'unknown')]]} /></div>;
  });
}

export function Findings({ rows }) {
  if (!rows?.length) return <Empty title="No results yet">The agents have not reported.</Empty>;
  return rows.map((r, n) => {
    const o = r.output ?? {};
    const brief = r.agent_name === 'triage' ? `Severity ${o.confirmed_severity ?? '?'}, blast radius ${o.blast_radius ?? '?'}, decision: ${words(o.escalation_decision)}`
      : r.agent_name === 'investigation' ? `Verdict ${o.ioc_reputation?.overall_verdict ?? 'unknown'}, confidence ${o.ti_confidence ?? 'unknown'}, spread: ${o.lateral_movement_detected ? 'yes' : 'no'}` : r.error_message ?? words(r.action);
    return <details key={n}><summary><b>{r.agent_name}</b> <span className="muted">{brief}</span> <Chip tone={r.success ? 'ok' : 'bad'}>{r.success ? 'Done' : 'Failed'}</Chip></summary><pre>{JSON.stringify(o, null, 2)}</pre></details>;
  });
}

const STEP = { detected: 'warn', planned: 'run', agent_ok: 'ok', agent_failed: 'bad', approval_requested: 'warn', approval_approved: 'ok', approval_rejected: 'bad', approval_expired: 'bad', workflow_resumed: 'run', verified: 'ok', verification_failed: 'bad', closed: 'ok' };
export function Timeline({ rows }) {
  if (!rows?.length) return <Empty title="No steps recorded">Steps appear here as they happen.</Empty>;
  return <ul className="feed">{rows.map((e, i) => <li key={i}><span className={`d ${STEP[e.kind] ?? ''}`} /><p><b>{words(e.kind)}</b>{e.actor && ` by ${e.actor}`}{e.text && <>: {words(e.text)}</>}{e.detail && <span className="muted"> ({words(e.detail).slice(0, 200)})</span>}</p><Time v={e.at} /></li>)}</ul>;
}

export const CaseLink = ({ url, n }) => url && /^https?:\/\//.test(url) ? <a href={url} target="_blank" rel="noopener noreferrer">TheHive case{n ? ` #${n}` : ''}</a> : <span className="muted">TheHive case not created yet</span>;
export const workflowText = a => a.status === 'PENDING' ? 'The workflow is paused.' : !a.resumed_at ? 'Decision saved. The workflow is about to resume.' : a.status === 'APPROVED' ? `The workflow resumed ${ago(a.resumed_at)} and the approved action was released.` : `The workflow resumed ${ago(a.resumed_at)}. Nothing was executed.`;
export const APPROVAL = { PENDING: 'pending', APPROVED: 'approved', REJECTED: 'rejected', EXPIRED: 'timeout' };

/** The human-in-the-loop decision. Sends the stored action_hash so the backend
 *  refuses the decision if the proposed actions changed after they were shown. */
export function DecisionCard({ p, prefix, onDone }) {
  const { ask, toast, profile, authLost } = useApp();
  const [busy, setBusy] = useState(null), [result, setResult] = useState(null);
  const left = Math.max(0, (date(p.expires_at) - Date.now()) / 1000);
  const can = profile?.can_approve;
  const decide = async yes => {
    const r = await ask({ title: yes ? 'Approve these actions?' : 'Reject these actions?', text: yes ? 'The agents will change real machines right away, exactly as listed.' : 'The held actions will never run for this incident. The report is still written.',
      label: yes ? 'Reason (optional)' : 'Reason (required)', button: yes ? 'Approve' : 'Reject', tone: yes ? 'primary' : 'danger', required: !yes, check: !yes && 'Also call for a person to take over (Slack)' });
    if (!r) return;
    setBusy(yes ? 'approve' : 'reject');
    try {
      const out = await api(`/approvals/${enc(p.approval_id)}/${yes ? 'approve' : 'reject'}`, yes ? { action_hash: p.action_hash, reason: r.value } : { action_hash: p.action_hash, reason: r.value, escalate: r.checked });
      setResult(out);
      toast(yes ? (out.workflow === 'resumed' ? 'Approved. The workflow has resumed.' : 'Approved. The workflow resumes in a moment.') : 'Rejected. Nothing will be changed.');
      setTimeout(() => onDone?.(out), 900);
    } catch (e) { if (e.status === 401) authLost(); else toast(e.message, true); }
    finally { setBusy(null); }
  };
  return <section className={`approval ${result ? (result.status === 'APPROVED' ? 'done-ok' : 'done-bad') : ''}`}>
    <div className="row"><div>
      <h2>{p.rule_description ?? 'Waiting for your decision'}</h2>
      <p className="muted">{prefix}<Sev s={p.severity} /> {p.source_ip && <>From <span className="mono">{p.source_ip}</span> · </>}{p.hostname && `Target ${p.hostname} · `}{p.mitre_technique && `${p.mitre_technique} ${p.mitre_tactic ?? ''} · `}{left > 0 ? `${Math.ceil(left / 60)} min left to decide` : 'time is up'} · <CaseLink url={p.case_url} n={p.case_number} /></p></div>
      {result ? <Chip tone={result.status === 'APPROVED' ? 'ok' : 'bad'}>{result.status === 'APPROVED' ? 'Approved' : 'Rejected'} by {result.analyst_id}</Chip>
        : can ? <div className="btns"><button className="btn danger" onClick={() => decide(false)} disabled={!!busy || !left}>{busy === 'reject' ? 'Saving…' : 'Reject'}</button><button className="btn primary" onClick={() => decide(true)} disabled={!!busy || !left}>{busy === 'approve' ? 'Saving…' : 'Approve'}</button></div>
          : <Chip>Only analysts and administrators can decide</Chip>}</div>
    <h3>Why a person must decide</h3><p>{p.reason_for_approval}</p>
    <h3>Exactly what will run if you approve</h3><ActionList params={p.action_parameters} />
    <h3>AI summary</h3><p>{p.ai_analysis_summary || 'No summary recorded.'}</p>
    {p.findings && <><h3>What the agents found</h3><Findings rows={p.findings} /></>}
    {p.timeline && <details><summary><b>Timeline</b> <span className="muted">{p.timeline.length} steps</span></summary><Timeline rows={p.timeline} /></details>}
  </section>;
}

export function checkState(c) { return c.escalated ? ['Escalated to analyst', 'bad'] : c.last_check_ok === false ? ['Not in place', 'bad'] : c.last_check_ok ? (c.reapply_count ? ['Re-applied, now in place', 'ok'] : ['In place', 'ok']) : ['Waiting for first check', 'warn']; }
export function ChecksTable({ rows }) {
  if (!rows.length) return <Empty title="No changes to verify">When response or containment changes a machine, the change is re-checked right away, after 5 and after 15 minutes.</Empty>;
  return <div className="scroll"><table><thead><tr><th>Change</th><th>Target</th><th>Checks</th><th>State</th><th>Fixes</th><th>Last check</th><th>Incident</th></tr></thead><tbody>{rows.map((c, i) => { const [t, tone] = checkState(c); return <tr key={i}><td><b>{words(c.check_type)}</b></td><td className="mono">{c.target}</td>
    <td><div className="ticks">{['T+0', 'T+5', 'T+15'].map((t, n) => <i key={t} className={n + 1 < c.check_count ? 'done' : n + 1 === c.check_count ? (c.last_check_ok ? 'ok' : 'bad') : ''} title={n < c.check_count ? 'checked' : 'not checked yet'}>{t}{n < c.check_count ? ' ✓' : ''}</i>)}</div></td>
    <td><Chip tone={tone}>{t}</Chip>{c.last_check_reason && !c.last_check_ok && <div className="small muted">{c.last_check_reason}</div>}</td><td>{c.reapply_count ?? 0}</td><td><Time v={c.verified_at} /></td><td><IncLink id={c.incident_id} /></td></tr>; })}</tbody></table></div>;
}

export function DecisionList({ decisions }) {
  if (!decisions?.length) return <Empty title="No decisions yet">Each plan is explained here.</Empty>;
  return decisions.map((x, i) => <details key={`${x.incident_id}-${i}`}><summary><Sev s={x.severity} /> <span style={{ flex: 1, minWidth: 140 }}>{x.rule_description ?? x.incident_id}</span> <Chip tone={isLLM(x) ? 'ok' : 'warn'}>{isLLM(x) ? 'Orchestrator plan' : 'Fallback rules'}</Chip></summary>
    <p style={{ marginTop: 8 }}>{x.reasoning_summary ?? 'No reason recorded.'}</p><p className="small muted" style={{ marginTop: 6 }}>Agents: {(x.task_plan?.agent_sequence ?? []).join(' → ')} · {ago(x.created_at)} · <IncLink id={x.incident_id} /></p></details>);
}

export { when, taskMeta, StatusChip, ApprovalChip };
