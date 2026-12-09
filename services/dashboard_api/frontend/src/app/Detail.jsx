import { useEffect, useRef, useState } from 'react';
import { api, enc, when, ago, date, secs, words, taskMeta, isLLM } from '../lib/api.js';
import { usePoll, useApp } from '../lib/hooks.js';
import { Card, Chip, Sev, StatusChip, ApprovalChip, TaskChip, Empty, PageSkeleton, LoadError, Dl, ANALYST } from '../ui/ui.jsx';
import { Icon } from '../ui/icons.jsx';
import { DecisionCard, Timeline, ChecksTable, CaseLink, workflowText, APPROVAL, Owner } from './common.jsx';

const ORDER = ['triage', 'investigation', 'response', 'containment', 'notification'];
const pctOf = v => v === undefined || v === null ? null : `${Math.round(v * 100)}%`;

/** Plain-language account of a critical incident, assembled only from what
 *  PROTEGO stored: the orchestrator's written reasoning summary, the agents'
 *  structured outputs, the approval record and the analyst report. */
function CriticalReasoning({ i, live, dl, tasks, results, ap, report }) {
  const tri = results.find(r => r.agent_name === 'triage')?.output ?? {};
  const inv = results.find(r => r.agent_name === 'investigation')?.output ?? {};
  const rep = inv.ioc_reputation ?? live.ioc_reputation ?? {};
  const g = k => tri[k] ?? live[k];
  const done = tasks.filter(t => ['response', 'containment'].includes(t.agent));
  const sections = [
    ['What was detected', [i.rule_description && `Wazuh rule ${i.rule_id ?? ''} reported “${i.rule_description}”.`,
      i.source_ip && `The activity came from ${i.source_ip}${i.hostname ? ` against ${i.hostname}` : ''}${i.username ? `, involving the account ${i.username}` : ''}.`,
      i.mitre_technique && `It maps to MITRE ATT&CK ${i.mitre_technique}${i.mitre_tactic ? ` (${i.mitre_tactic})` : ''}.`,
      (i.raw_event?.kill_chain_stages ?? []).length > 1 && `Correlation linked several attack stages: ${i.raw_event.kill_chain_stages.join(' → ')}.`]],
    ['Why it was rated critical', [`The detection engine scored it ${i.severity ?? '?'} of 10${i.asset_criticality ? `; the target's asset importance is ${i.asset_criticality}` : ''}.`,
      g('confirmed_severity') !== undefined && `Triage confirmed severity ${g('confirmed_severity')} with a blast radius of ${g('blast_radius') ?? 'unknown'}${g('affected_systems_count') !== undefined ? ` (${g('affected_systems_count')} systems)` : ''}.`,
      g('false_positive_probability') !== undefined && `Triage estimated a ${pctOf(g('false_positive_probability'))} chance that this is a false alarm.`,
      g('escalation_decision') && `Its recommended next step was: ${words(g('escalation_decision'))}.`]],
    ['What the investigation found', [rep.overall_verdict && `Threat-intelligence verdict for the source: ${rep.overall_verdict}${inv.ti_confidence ?? live.ti_confidence ? ` (confidence ${pctOf(inv.ti_confidence ?? live.ti_confidence)})` : ''}.`,
      rep.virustotal && (rep.virustotal.skipped ? `VirusTotal was skipped: ${rep.virustotal.skipped}.` : rep.virustotal.error ? 'VirusTotal could not be reached.' : `VirusTotal reputation: ${rep.virustotal.reputation}.`),
      rep.misp && (rep.misp.error ? 'MISP could not be reached.' : rep.misp.found ? `MISP knows this indicator (threat level ${rep.misp.threat_level}).` : 'MISP has no record of this indicator.'),
      (inv.lateral_movement_detected ?? live.lateral_movement_detected) !== undefined && ((inv.lateral_movement_detected ?? live.lateral_movement_detected) ? 'Signs of lateral movement to other systems were found.' : 'No lateral movement to other systems was found.')]],
    ['How the orchestrator decided', [dl ? `${isLLM(dl) ? 'The LLM orchestrator' : 'The fallback rule engine (the LLM was unavailable)'} wrote: “${dl.reasoning_summary ?? 'no summary recorded'}”` : 'No plan was stored for this incident.',
      dl?.task_plan?.agent_sequence && `Planned agents: ${dl.task_plan.agent_sequence.join(' → ')}.`]],
    ['Human approval', [i.approval_required ? (ap ? `Approval was required: ${(ap.reason_for_approval ?? 'high-risk action').replace(/\.$/, '')}. Status: ${words(APPROVAL[ap.status] ?? ap.status)}${ap.analyst_id ? ` by ${ap.analyst_id}` : ''}${ap.decision_reason ? ` (“${ap.decision_reason}”)` : ''}.` : `Approval was required; status ${words(i.approval_status)}.`) : 'No approval was required for the planned actions.']],
    ['What was done', done.length ? done.map(t => `${words(t.agent)}: ${words(t.action)} — ${taskMeta(t.state)[0].toLowerCase()}${t.error ? ` (${words(t.error)})` : ''}.`) : ['No response or containment action has run.']],
  ].map(([h, lines]) => [h, lines.filter(Boolean)]).filter(([, l]) => l.length);
  return <Card className="reason-card" title={<><Icon name="brain" size={18} /> Critical incident reasoning</>} extra={<Chip tone="bad">Risk {Math.max(i.severity ?? 0, g('confirmed_severity') ?? 0)}/10</Chip>}>
    <p className="small muted" style={{ marginBottom: 12 }}>Assembled from what PROTEGO recorded: the orchestrator's written reasoning summary, the agents' results and the approval record. It is not the model's internal thought process.</p>
    <div className="reason-grid">{sections.map(([h, l]) => <section key={h}><h3>{h}</h3><ul>{l.map((x, n) => <li key={n}>{x}</li>)}</ul></section>)}</div>
    {report && <details><summary><b>Full analyst report from the notification agent</b></summary><div className="prose">{report}</div></details>}
  </Card>;
}

function Ownership({ id, who, onDone }) {
  const { canWrite, user, toast, authLost } = useApp();
  const [list, setList] = useState(null), [busy, setBusy] = useState(false);
  useEffect(() => { if (canWrite) api('/assignees').then(r => setList(r.assignees), () => setList([])); }, [canWrite]);
  const set = async v => {
    setBusy(true);
    try { await api(`/incidents/${enc(id)}/assign`, { assignee: v || null }); toast(v ? `Assigned to ${v}.` : 'Owner removed.'); onDone?.(); }
    catch (e) { if (e.status === 401) authLost(); else toast(e.message, true); }
    finally { setBusy(false); }
  };
  if (!canWrite) return <Owner who={who} />;
  return <div className="controls"><select aria-label="Owner" value={who ?? ''} disabled={busy || !list} onChange={e => set(e.target.value)}>
    <option value="">Unassigned</option>{(list ?? []).map(a => <option key={a.username} value={a.username}>{a.display_name} ({a.username})</option>)}
    {who && list && !list.some(a => a.username === who) && <option value={who}>{who}</option>}</select>
    {who !== user && list?.some(a => a.username === user) && <button className="btn" disabled={busy} onClick={() => set(user)}>Take it</button>}</div>;
}

export default function Detail({ id, query }) {
  const { canWrite, toast, ask, authLost, user } = useApp();
  const note = useRef(null);
  const { data, error, reload } = usePoll(async () => {
    const [d, t] = await Promise.all([api(`/incidents/${enc(id)}`), api(`/incidents/${enc(id)}/timeline`).catch(e => { if (e.status === 401) throw e; return null; })]);
    return { ...d, timeline: t?.timeline };
  }, [id]);
  const focus = query.get('focus');
  useEffect(() => { if (data && focus) document.getElementById(focus)?.scrollIntoView({ block: 'start' }); }, [!!data, focus]); // eslint-disable-line
  if (!data) return error ? (error.status === 404 ? <Card><Empty title="This incident does not exist"><a href="#/incidents">Back to all incidents</a></Empty></Card> : <LoadError error={error} />) : <PageSkeleton />;
  const d = data, i = d.incident ?? d.live_context, live = d.live_context ?? {}, raw = i.raw_event ?? live;
  const tasks = d.tasks ?? [], dl = d.decision_log?.at(-1), ap = d.approval;
  const steps = [['Detected', 'ok', when(i.detected_at ?? i.created_at)], ['Planned', dl || tasks.length ? 'ok' : 'run', dl ? (isLLM(dl) ? 'by the orchestrator' : 'by fallback rules') : '']];
  if (i.approval_required) steps.push(['Approval', { approved: 'ok', rejected: 'bad', timeout: 'bad', pending: 'warn' }[i.approval_status] ?? '', words(i.approval_status)]);
  ORDER.forEach(a => { const t = tasks.find(x => x.agent === a); if (t) steps.push([a, taskMeta(t.state)[1], taskMeta(t.state)[0]]); });
  if (d.verification?.length) steps.push(['Verified', d.verification.some(v => v.last_check_ok === false) ? 'bad' : d.verification.every(v => v.last_check_ok) ? 'ok' : 'run', `${d.verification.length} checks`]);
  steps.push(['Closed', i.closed_at ? 'ok' : '', i.closed_at ? when(i.closed_at) : 'not yet'], ['Learned', i.learned_at ? 'ok' : '', i.learned_at ? when(i.learned_at) : 'not yet']);
  const rep = live.ioc_reputation ?? {}, results = Object.values(d.results ?? {}).filter(Boolean);
  const report = results.find(r => r.agent_name === 'notification')?.output?.analyst_report;
  const critical = Math.max(i.severity ?? 0, live.confirmed_severity ?? 0) >= 9;
  const send = async (path, body, ok) => {
    try { await api(path, { analyst: user, ...body }); toast(ok); reload(); return true; }
    catch (e) { if (e.status === 401) authLost(); else toast(e.message, true); return false; }
  };
  const markFp = async () => {
    const r = await ask({ title: 'Mark as a false alarm?', text: 'The AI remembers this pattern and trusts similar alerts less.', label: 'Why is it a false alarm?', button: 'Mark false alarm', required: true });
    if (r) send(`/incidents/${enc(i.incident_id)}/false_positive`, { reason: r.value }, 'Marked as a false alarm.');
  };
  const saveNote = async () => {
    const v = note.current?.value.trim();
    if (!v) return toast('Write something first.', true);
    if (await send(`/incidents/${enc(i.incident_id)}/notes`, { note: v }, 'Note saved.') && note.current) note.current.value = '';
  };
  return <>
    <div className="head rise"><div><a href="#/incidents" className="back">‹ All incidents</a><h1>{i.rule_description ?? 'Incident'}</h1><p><span className="mono">{i.incident_id}</span> · detected {ago(i.detected_at ?? i.created_at)}</p></div>
      <div className="controls"><Sev s={i.severity} /> <StatusChip s={i.status} /> <ApprovalChip s={i.approval_status} />
        {i.false_positive ? <Chip>False alarm</Chip> : canWrite && <button className="btn" onClick={markFp}>Mark as false alarm</button>}
        <a className="btn primary" href={`/api/incidents/${enc(i.incident_id)}/report.pdf`} download title="Download a PDF report of this incident"><Icon name="download" size={16} />Download PDF report</a></div></div>
    {ap?.status === 'PENDING' && date(ap.expires_at) > Date.now() && <DecisionCard p={{ ...i, ...ap, case_url: d.case?.case_url, case_number: d.case?.case_number }} onDone={reload} />}
    <Card className="mb"><div className="steps">{steps.map(([n, t, s]) => <div key={n} className={`step ${t}`}><b>{n}</b>{s}</div>)}</div></Card>
    <div className="grid">
      <Card className="c6" title="The attack" extra={<Ownership id={i.incident_id} who={i.assigned_to} onDone={reload} />}>
        <Dl rows={[['Source IP', <span className="mono">{i.source_ip ?? '–'}</span>], ['Location', [raw.geo_city, raw.geo_country].filter(Boolean).join(', ')], ['Target host', i.hostname], ['Destination IP', i.destination_ip], ['User', i.username], ['Department', raw.user_department],
          ['Asset importance', i.asset_criticality], ['MITRE technique', [i.mitre_technique, i.mitre_tactic].filter(Boolean).join(' · ')], ['Attack stages', (raw.kill_chain_stages ?? []).join(' → ')], ['Wazuh rule', i.rule_id], ['Alerts grouped', raw.correlated_event_ids?.length],
          ['Unusual behaviour', raw.anomaly_score === null || raw.anomaly_score === undefined ? null : `${raw.is_anomaly ? 'Yes' : 'No'} (score ${Number(raw.anomaly_score).toFixed(3)})`],
          ['Owner', i.assigned_to && `${i.assigned_to}${i.assigned_at ? `, since ${when(i.assigned_at)}` : ''}`], ['Time to detect', d.metrics && secs(d.metrics.mttd_seconds)], ['Time to respond', d.metrics && secs(d.metrics.mttr_seconds)]]} /></Card>
      <Card className="c6" title="What the agents found">
        {live.confirmed_severity === undefined && live.ti_confidence === undefined ? <Empty title="No findings stored">Findings are kept for a limited time, or the agents have not reported yet.</Empty> :
          <Dl rows={[['Confirmed severity', live.confirmed_severity], ['Blast radius', live.blast_radius], ['Systems affected', live.affected_systems_count], ['Chance of false alarm', pctOf(live.false_positive_probability)], ['Threat intel confidence', pctOf(live.ti_confidence)],
            ['Verdict', rep.overall_verdict], ['VirusTotal', rep.virustotal && (rep.virustotal.skipped ? `Skipped: ${rep.virustotal.skipped}` : rep.virustotal.error ? 'Could not be reached' : rep.virustotal.reputation)],
            ['MISP', rep.misp && (rep.misp.error ? 'Could not be reached' : rep.misp.found ? `Known, threat level ${rep.misp.threat_level}` : 'Not known')],
            ['Spread to other systems', live.lateral_movement_detected === undefined ? null : live.lateral_movement_detected ? 'Detected' : 'Not detected'], ['Recommended step', live.escalation_decision && words(live.escalation_decision)]]} />}</Card>
    </div>
    {critical && <div id="reasoning" className="mb"><CriticalReasoning i={i} live={live} dl={dl} tasks={tasks} results={results} ap={ap} report={report} /></div>}
    <div className="grid">
      <Card className="c6" title="Orchestrator reasoning" extra={dl && <Chip tone={isLLM(dl) ? 'ok' : 'warn'}>{isLLM(dl) ? 'Orchestrator plan' : 'Fallback rules used'}</Chip>}>
        {dl ? <p>{dl.reasoning_summary ?? 'No reason recorded.'}</p> : <Empty title="No plan recorded">This incident has no stored plan.</Empty>}
        {ap && ap.status !== 'PENDING' && <><h3>Approval</h3><p><ApprovalChip s={APPROVAL[ap.status]} /> by {ap.analyst_id}, {when(ap.decided_at)}{ap.decision_reason && <><br />“{ap.decision_reason}”</>}<br />{workflowText(ap)}</p><p className="small muted">{ap.proposed_action}</p></>}
        <h3>Case</h3><p><CaseLink url={d.case?.case_url} n={d.case?.case_number} /></p></Card>
      <Card className="c6" title="Agent tasks">
        {tasks.length ? [...tasks].sort((a, b) => ORDER.indexOf(a.agent) - ORDER.indexOf(b.agent)).map(t => { const r = d.results?.[t.task_id] ?? d.agent_actions?.find(a => a.task_id === t.task_id);
          return <details key={t.task_id}><summary><b>{words(t.agent)}</b> <span className="muted">{words(t.action)}</span> <TaskChip s={t.state} /></summary>{t.error && <p className="t-bad small">{words(t.error)}</p>}<pre>{JSON.stringify(r?.output ?? 'No output recorded', null, 2)}</pre></details>; })
          : <Empty title="No tasks yet">The orchestrator has not planned this incident.</Empty>}</Card>
    </div>
    <Card className="mb" title="Timeline"><Timeline rows={d.timeline} /></Card>
    <Card className="mb" title="Was the response really applied?"><ChecksTable rows={d.verification ?? []} /></Card>
    <div className="grid">
      <Card className="c6" title="Analyst report">{report ? <div className="prose">{report}</div> : <Empty title="No report stored">The notification agent writes it at the end.</Empty>}</Card>
      <Card className="c6" title="Post-mortem">{d.postmortem?.report ? <div className="prose">{typeof d.postmortem.report === 'string' ? d.postmortem.report : JSON.stringify(d.postmortem.report, null, 2)}</div> : <Empty title="Not written yet">The learning agent writes it after the incident closes.</Empty>}</Card>
    </div>
    <div className="grid">
      <Card className="c6" title="Analyst notes">{(d.notes ?? []).map((n, k) => <p key={k} style={{ marginBottom: 10 }}><b>{n.analyst}</b> {ANALYST[n.kind] ?? words(n.kind)} <span className="muted small">{ago(n.created_at)}</span>{n.note && <><br />{n.note}</>}</p>)}
        {canWrite ? <><textarea className="field" ref={note} placeholder="Write what you checked or decided" aria-label="New note" maxLength={4000} /><p style={{ marginTop: 8 }}><button className="btn primary" onClick={saveNote}>Save note</button></p></>
          : <p className="small muted">Viewers can read notes but not add them.</p>}</Card>
      <Card className="c6" title="Original alert"><details><summary>Show the full alert</summary><pre>{JSON.stringify(raw, null, 2)}</pre></details></Card>
    </div>
  </>;
}
