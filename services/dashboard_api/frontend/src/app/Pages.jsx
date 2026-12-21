import { useState } from 'react';
import { api, enc, ago, when, secs, ms, pct, words, taskMeta, AGENT_JOB, ROLE_LABEL } from '../lib/api.js';
import { usePoll, useApp } from '../lib/hooks.js';
import { Head, Card, Stats, HoursSelect, Chip, Sev, Time, Empty, IncLink, TaskChip, StatusChip, ApprovalChip, Feed, PageSkeleton, LoadError } from '../ui/ui.jsx';
import { Columns, TrendLine, StackBar, Bars, Topology } from '../ui/charts.jsx';
import { IconBox } from '../ui/icons.jsx';
import { health, agentState, PipelineFlow, ChecksTable, DecisionCard, DecisionList, workflowText } from './common.jsx';

const Wait = ({ data, error }) => !data && (error ? <LoadError error={error} /> : <PageSkeleton />);

// ------------------------------------------------------------ agents
export function Agents() {
  const { hours, setHours } = useApp();
  const p = usePoll(async () => { const [a, h, r] = await Promise.all([api(`/agents/activity?hours=${hours}`), api('/health/agents'), api('/reasoning?limit=12')]); return { a, h, r }; }, [hours]);
  if (!p.data) return <Wait {...p} />;
  const { a, h, r } = p.data;
  const hb = Object.fromEntries((h.agents ?? []).map(x => [x.agent, x]));
  return <>
    <Head title="Agent Health" sub="Each agent's heartbeat, current work, errors and track record"><HoursSelect value={hours} onChange={setHours} /></Head>
    <Card className="mb" title="Task outcomes" extra={<span className="small muted">All agents, in this period</span>}>
      <StackBar parts={['completed', 'running', 'pending', 'failed', 'held', 'skipped', 'cancelled'].map(k => [k, taskMeta(k)[0], taskMeta(k)[2], a.agents.reduce((n, g) => n + (g.states?.[k] ?? 0), 0)])} none="No agent tasks yet" /></Card>
    <div className="grid stagger">{a.agents.map(g => {
      const beat = hb[g.agent] ?? { agent: g.agent, alive: g.alive };
      const [st, tone, why] = agentState(beat, a), s = g.states, t = g.running[0];
      const lastErr = a.tasks.find(x => x.agent === g.agent && x.state === 'failed');
      return <section key={g.agent} className={`card c4 agent lift st-${tone}`}>
        <div className="agent-h"><IconBox name={g.agent} /><div style={{ flex: 1 }}><b>{g.agent}</b><span className="muted small">{AGENT_JOB[g.agent] ?? ''}</span></div><Chip tone={tone} title={why}>{st}</Chip></div>
        <div className="stat"><div><b>{s.completed ?? 0}</b>completed</div><div><b className={s.failed ? 't-bad' : ''}>{s.failed ?? 0}</b>failed</div><div><b>{s.pending ?? 0}</b>pending</div><div><b>{(s.held ?? 0) + (s.skipped ?? 0) + (s.cancelled ?? 0)}</b>not run</div></div>
        <div className="kv small"><span>Last heartbeat</span><b>{beat.alive ? (beat.heartbeat_age_seconds !== null && beat.heartbeat_age_seconds !== undefined ? `${secs(beat.heartbeat_age_seconds)} ago` : 'current') : 'none'}</b>
          <span>Current activity</span><b>{t ? <>{words(t.action)} · <IncLink id={t.incident_id} /></> : beat.tasks_in_progress ? `${beat.tasks_in_progress} in progress` : 'idle'}</b>
          <span>Last task</span><b>{g.last_at ? `${words(g.last_action)}, ${ago(g.last_at)}` : 'none in this period'}</b></div>
        {lastErr && <p className="small t-bad" title={lastErr.error ?? ''}>Last error {ago(lastErr.at)}: {words(lastErr.error ?? lastErr.action).slice(0, 120)}</p>}
        {g.agent === 'learning' && <a className="small" href="#/learning">See every learning step, embedding and ChromaDB update ›</a>}
      </section>;
    })}</div>
    <div className="grid"><Card className="c7" title="Task history" extra={<span className="small muted">latest {Math.min(a.tasks.length, 40)}</span>}>{a.tasks.length ? <div className="scroll" style={{ maxHeight: 560, overflowY: 'auto' }}><table><thead><tr><th>Agent</th><th>Task</th><th>Incident</th><th>Result</th><th>Time</th></tr></thead><tbody>{a.tasks.slice(0, 40).map(t => <tr key={t.task_id}><td><b>{words(t.agent)}</b></td><td>{words(t.action)}{t.error && <div className="small muted">{words(t.error).slice(0, 110)}</div>}</td><td><IncLink id={t.incident_id} /></td><td><TaskChip s={t.state} /></td><td><Time v={t.at} /></td></tr>)}</tbody></table></div> : <Empty title="No tasks in this period">Pick a longer period or wait for an incident.</Empty>}</Card>
      <Card className="c5" title="How the orchestrator decided"><DecisionList decisions={r.decisions} /></Card></div>
  </>;
}

// ------------------------------------------------------------ learning
const ACTOR = { memory: 'ChromaDB', orchestrator: 'Orchestrator', learning: 'Learning agent' };
function StageBox({ s }) {
  const ok = +s.ok || 0, bad = +s.failed || 0, skip = +s.skipped || 0, total = ok + bad + skip;
  const tone = !total ? 'idle' : bad && s.last_at && s.last_at !== s.last_ok_at ? 'bad' : 'ok';
  return <div className={`lstep ${tone}`} data-tip={`${s.label}|${ok} done · ${bad} failed${skip ? ` · ${skip} skipped` : ''}${s.avg_ms !== null && s.avg_ms !== undefined ? `|average ${ms(+s.avg_ms)}` : ''}`}>
    <b>{s.label}</b><div className="n num">{total ? ok : '–'}</div>
    <small>{total ? <>{bad > 0 && <span className="t-bad">{bad} failed · </span>}{s.last_at ? ago(s.last_at) : ''}</> : 'not run yet'}</small>
    <div className="bar-s">{total > 0 && <><i style={{ width: `${ok / total * 100}%`, background: 'var(--accent)' }} /><i style={{ width: `${skip / total * 100}%`, background: 'var(--faint)' }} /><i style={{ width: `${bad / total * 100}%`, background: 'var(--red)' }} /></>}</div></div>;
}
export function Learning() {
  const { hours, setHours } = useApp();
  const p = usePoll(() => api(`/learning?hours=${hours}`), [hours]);
  if (!p.data) return <Wait {...p} />;
  const d = p.data, t = d.totals, m = d.memory ?? {}, labels = Object.fromEntries([...d.pipeline, ...d.knowledge].map(s => [s.stage, s.label]));
  const seeded = m.available && m.learned_incidents_count !== null && m.learned_incidents_count !== undefined ? m.incidents_count - m.learned_incidents_count : null;
  const lastStore = d.pipeline.find(s => s.stage === 'embedding_indexed');
  return <>
    <Head title="Learning Agent" sub="How PROTEGO turns closed incidents into knowledge it reuses for the next attack"><HoursSelect value={hours} onChange={setHours} /></Head>
    {!d.tracking_since && <Card className="mb"><p className="muted">No learning step has been recorded yet. Steps are tracked from this version on; counts that come from incidents and ChromaDB are complete.</p></Card>}
    <Stats items={[
      { label: 'Incidents learned', value: t.processed, sub: `in this period · ${t.processed_ever} in total · ${t.waiting} waiting`, lead: true },
      { label: 'Embeddings generated', value: t.embeddings_generated, sub: t.embedding_dimensions ? `${t.embedding_dimensions}-dimension vectors · ${t.embedding_model}` : `model ${t.embedding_model ?? 'not reported'}` },
      { label: 'Stored in ChromaDB', value: m.available ? m.incidents_count + (m.false_positives_count ?? 0) : '–', sub: m.available ? `knowledge-base records · ${t.embeddings_indexed} indexed in this period` : `ChromaDB unavailable: ${m.error ?? 'no answer'}`, tone: m.available ? '' : 't-bad' },
      { label: 'Knowledge retrievals', value: t.retrievals, sub: t.retrievals ? `${t.retrievals_with_matches} found similar past incidents (${pct(t.retrievals_with_matches, t.retrievals)})` : 'none in this period' },
    ]} />
    <Card className="mb" title="Learning pipeline" extra={<span className="small muted">Steps run for each closed incident, in order · counts in this period</span>}>
      <div className="lpipe">{d.pipeline.map(s => <StageBox key={s.stage} s={s} />)}</div>
      <h3>Knowledge use and upkeep</h3><div className="lpipe">{d.knowledge.map(s => <StageBox key={s.stage} s={s} />)}</div></Card>
    <div className="grid">
      <Card className="c8" title="Activity timeline" extra={<span className="small muted">{d.events.length} latest steps{d.tracking_since && ` · tracked since ${when(d.tracking_since)}`}</span>}>
        {d.events.length ? <ul className="feed" style={{ maxHeight: 560 }}>{d.events.map(e => <li key={e.id} className="row-in"><span className={`d ${{ ok: 'ok', failed: 'bad', skipped: 'warn' }[e.status] ?? ''}`} />
          <p><b>{labels[e.stage] ?? words(e.stage)}</b><span className="tag">{ACTOR[e.actor] ?? e.actor}</span>{e.status === 'failed' && <span className="t-bad"> failed</span>}
            <br /><span className="muted">{e.detail ?? ''}{e.duration_ms !== null && ` · ${ms(e.duration_ms)}`}</span>
            {e.stage === 'retrieval' && e.data?.matches?.length > 0 && <><br /><span className="small muted">Matched: {e.data.matches.join(', ')}{e.data.top_similarity !== null && e.data.top_similarity !== undefined && ` (best similarity ${Math.round(e.data.top_similarity * 100)}%)`}</span></>}
            {e.incident_id && <> <a className="small" href={`#/incident/${enc(e.incident_id)}`}>{e.incident_id}</a></>}</p><Time v={e.created_at} /></li>)}</ul>
          : <Empty title="No learning activity yet">Each step appears here the moment the learning agent or ChromaDB runs it.</Empty>}</Card>
      <div className="c4 col-stack">
        <Card title="Knowledge base" extra={m.available ? <Chip tone="ok">ChromaDB online</Chip> : <Chip tone="bad">Unavailable</Chip>}>
          {m.available ? <div className="kv">
            <span>Incident memories</span><b className="num">{m.incidents_count}</b>
            {seeded !== null && <><span>· from real incidents</span><b className="num">{m.learned_incidents_count}</b><span>· seed examples</span><b className="num">{seeded}</b></>}
            <span>False-alarm patterns</span><b className="num">{m.false_positives_count}</b>
            <span>Embedding model</span><b>{m.embedding_model ?? t.embedding_model ?? '–'}</b>
            <span>Vector size</span><b>{t.embedding_dimensions ? `${t.embedding_dimensions} dimensions` : 'not recorded yet'}</b>
            <span>Last stored</span><b>{lastStore?.last_ok_at ? ago(lastStore.last_ok_at) : '–'}</b>
            <span>Average indexing time</span><b>{lastStore?.avg_ms !== null && lastStore?.avg_ms !== undefined ? ms(+lastStore.avg_ms) : '–'}</b></div>
            : <><p className="t-bad small">{m.error ?? 'The orchestrator did not answer.'}</p><p className="small muted" style={{ marginTop: 6 }}>Closed incidents stay unlearned and are retried until ChromaDB is back.</p></>}</Card>
        <Card title="How the knowledge is used">
          <div className="meter"><span>Retrievals with a match</span><div className="track"><div className="fill" style={{ width: `${t.retrievals ? t.retrievals_with_matches / t.retrievals * 100 : 0}%` }} /></div><b className="num">{pct(t.retrievals_with_matches, t.retrievals)}</b></div>
          <div className="kv" style={{ marginTop: 12 }}><span>Average best similarity</span><b>{t.avg_top_similarity !== null && t.avg_top_similarity !== undefined ? `${Math.round(t.avg_top_similarity * 100)}%` : '–'}</b>
            <span>Known false-alarm matches</span><b className="num">{t.fp_matches ?? 0}</b><span>Post-mortems written</span><b className="num">{t.postmortems}</b><span>Rule suggestions</span><b className="num">{t.recommendations}</b>
            <span>Failed steps</span><b className={`num ${t.failures ? 't-bad' : ''}`}>{t.failures}</b></div></Card>
      </div>
    </div>
    <div className="grid">
      <Card className="c6" title="Daily activity" extra={<div className="legend"><span><i style={{ background: 'var(--accent)' }} />Stored</span><span><i style={{ background: '#6f8a85' }} />Retrieved</span><span><i style={{ background: 'var(--red)' }} />Failed</span></div>}>
        <Columns series={d.days} keys={[['stored', 'Stored in ChromaDB', 'var(--accent)'], ['retrieved', 'Retrievals', '#6f8a85'], ['failed', 'Failed steps', 'var(--red)']]} /></Card>
      <Card className="c6" title="Errors and waiting incidents">
        {d.failures.length ? <ul className="feed" style={{ maxHeight: 220 }}>{d.failures.map(f => <li key={f.id}><span className="d bad" /><p><b>{labels[f.stage] ?? words(f.stage)}</b><span className="tag">{ACTOR[f.actor] ?? f.actor}</span><br /><span className="muted">{f.detail ?? 'No reason recorded'}</span>{f.incident_id && <> <a className="small" href={`#/incident/${enc(f.incident_id)}`}>{f.incident_id}</a></>}</p><Time v={f.created_at} /></li>)}</ul> : <Empty title="No failed steps">Nothing has failed in this period.</Empty>}
        <h3>Waiting to be learned ({d.waiting.length})</h3>
        {d.waiting.length ? <table><tbody>{d.waiting.map(w => <tr key={w.incident_id}><td><Sev s={w.severity} /></td><td className="grow">{w.rule_description ?? 'Unnamed rule'}<div className="small"><IncLink id={w.incident_id} /></div></td><td>{w.closed_at && <>closed <Time v={w.closed_at} /></>}</td></tr>)}</tbody></table> : <p className="small muted">Every closed incident has been learned.</p>}</Card>
    </div>
  </>;
}

// ------------------------------------------------------------ verification
export function Verification() {
  const p = usePoll(() => api('/verification'), []);
  if (!p.data) return <Wait {...p} />;
  const d = p.data, n = f => d.checks.filter(f).length;
  return <>
    <Head title="Response Verification" sub="Proof that each response action really took effect, and stayed in effect" />
    <Stats items={[
      { label: 'In place', value: n(c => c.last_check_ok === true), sub: `of ${d.checks.length} changes`, lead: true },
      { label: 'Waiting', value: n(c => c.last_check_ok === null), sub: 'for the first check' },
      { label: 'Re-applied', value: n(c => c.reapply_count > 0), sub: 'undone, then fixed automatically' },
      { label: 'Escalated', value: n(c => c.escalated), sub: 'need a person', tone: n(c => c.escalated) ? 't-bad' : '' },
    ]} />
    <Card className="mb" title="Verified changes"><ChecksTable rows={d.checks} /></Card>
    <Card title="Response and containment actions">{d.actions.length ? <div className="scroll"><table><thead><tr><th>Agent</th><th>Action</th><th>Attack</th><th>Incident</th><th>Result</th><th>Time</th></tr></thead><tbody>{d.actions.map(t => <tr key={t.task_id}><td><b>{t.agent}</b></td><td>{words(t.action)}{t.error && <div className="small muted">{words(t.error).slice(0, 140)}</div>}</td><td className="grow">{t.rule_description ?? '–'}</td><td><IncLink id={t.incident_id} /></td><td><TaskChip s={t.state} /></td><td><Time v={t.at} /></td></tr>)}</tbody></table></div> : <Empty title="No actions yet">Nothing has been changed on any machine.</Empty>}</Card>
  </>;
}

// ------------------------------------------------------------ system + self-healing
const DEP = { ok: ['Connected', 'ok'], configured: ['Set up', 'ok'], degraded: ['Limited', 'warn'], down: ['Not reachable', 'bad'], not_configured: ['Not set up', ''] };
const HEAL = { container_restarted: 'Restarted the container', restart: 'Restarted the container', restarted: 'Restarted the container' };
export function System() {
  const p = usePoll(async () => { const [s, h, f, i] = await Promise.all([api('/system'), api('/healing/events?limit=50'), api('/failed_events?limit=10'), api('/integrations').catch(() => null)]); return { s, h, f, i }; }, []);
  if (!p.data) return <Wait {...p} />;
  const { s, h, f, i } = p.data, x = health(s), o = s.orchestrator, hb = s.pipeline?.heartbeat;
  const svc = [['Orchestrator', o?.status === 'running', o?.status === 'running' ? `${s.active_plans} plans running` : o?.error ?? 'down'], ['Kafka', o?.kafka?.connected, o?.kafka?.connected ? 'messages flowing' : o?.kafka?.last_error ?? 'not connected'], ['Redis', o?.redis === 'connected', o?.redis ?? 'unknown'], ['PostgreSQL', s.postgres?.state === 'ok', s.postgres?.detail],
    ['AI memory (ChromaDB)', s.memory?.available, s.memory?.available ? `${s.memory.incidents_count} incidents, ${s.memory.false_positives_count} false alarms` : s.memory?.error ?? 'not ready'], ['Watchdog', s.watchdog_alive, s.watchdog_alive ? 'watching every container' : 'no heartbeat'], ['Pipeline test message', hb?.ok, hb ? `${secs(hb.latency_seconds)} round trip` : 'no reading']];
  const ev = h.events ?? [], recovered = ev.filter(e => e.recovered_at).length;
  return <>
    <Head title="System Health" sub="Every part of PROTEGO, its connections, and how it repairs itself"><Chip tone={x.chip}>{x.word}</Chip></Head>
    <Card className="mb" title="Pipeline"><PipelineFlow s={s} /></Card>
    {i && <Integrations i={i} />}
    <div className="grid"><Card className="c5" title="Core services"><table><tbody>{svc.map(([n, ok, t]) => <tr key={n}><td><b>{n}</b><div className="small muted">{t}</div></td><td style={{ textAlign: 'right' }}><Chip tone={ok ? 'ok' : 'bad'}>{ok ? 'Working' : 'Problem'}</Chip></td></tr>)}{(s.agents ?? []).map(a => <tr key={a.agent}><td><b>{a.agent} agent</b></td><td style={{ textAlign: 'right' }}><Chip tone={a.alive ? 'ok' : 'bad'}>{a.alive ? 'Working' : 'Offline'}</Chip></td></tr>)}</tbody></table></Card>
      <Card className="c7" title="Outside connections" extra={<span className="small muted">{s.dependencies?.checked_at ? `checked ${ago(s.dependencies.checked_at)}` : 'checking…'}</span>}><table><tbody>{(s.dependencies?.items ?? []).map(d => <tr key={d.name}><td><b>{d.name}</b><div className="small muted">{d.role}</div></td><td className="small muted">{d.detail}{d.ms !== undefined && ` (${d.ms} ms)`}</td><td style={{ textAlign: 'right' }}><Chip tone={(DEP[d.state] ?? ['', ''])[1]}>{(DEP[d.state] ?? [words(d.state)])[0]}</Chip></td></tr>)}</tbody></table></Card></div>
    <div className="grid"><Card className="c8" title="Self-healing log" extra={<span className="small muted">{ev.length ? `${recovered} of ${ev.length} recovered` : ''}</span>}>
      {ev.length ? <div className="scroll"><table><thead><tr><th>Component</th><th>What happened</th><th>Recovery action</th><th>Result</th><th>Recovered in</th><th>Time</th></tr></thead><tbody>{ev.map((e, k) => <tr key={e.id ?? k} className="row-in"><td><b>{e.agent_name}</b></td>
        <td>{e.log_summary ? e.log_summary.slice(0, 140) : `${e.agent_name} stopped${e.docker_exit_code !== null && e.docker_exit_code !== undefined ? ` (exit code ${e.docker_exit_code})` : ''}`}</td>
        <td>{HEAL[e.event_type] ?? words(e.event_type)}</td><td><Chip tone={e.recovered_at ? 'ok' : 'bad'}>{e.recovered_at ? 'Recovered' : 'Not recovered'}</Chip></td><td>{secs(e.recovery_time_seconds)}</td><td><Time v={e.recovered_at ?? e.created_at} /></td></tr>)}</tbody></table></div> : <Empty title="Nothing needed repair">Restarts and fixes are listed here.</Empty>}</Card>
      <Card className="c4" title="Messages that could not be processed">{f.events.length ? <table><tbody>{f.events.map((e, k) => <tr key={k}><td>{e.kafka_topic}</td><td><Time v={e.received_at} /></td></tr>)}</tbody></table> : <Empty title="None">Every message was handled.</Empty>}</Card></div>
  </>;
}

const HIVE = { ok: ['Connected', 'ok'], not_configured: ['Not set up', ''], unknown: ['Not checked yet', ''], unreachable: ['Unreachable', 'bad'],
  authentication: ['API key rejected', 'bad'], licence: ['Licence problem', 'bad'], permission: ['Missing permission', 'warn'],
  incompatible_api: ['Unsupported version', 'bad'], server_error: ['Server error', 'bad'], rate_limited: ['Rate limited', 'warn'] };
function Integrations({ i }) {
  const t = i.thehive ?? {}, [hw, ht] = HIVE[t.status] ?? [words(t.status ?? 'unknown'), 'warn'], b = i.backup ?? {};
  return <Card className="mb" title="Integrations and backups"><table><tbody>
    <tr><td><b>TheHive</b><div className="small muted">case management{t.checked_at && ` · checked ${ago(t.checked_at)}`}{t.queued_events ? ` · ${t.queued_events} updates queued` : ''}</div>
      {t.advice && t.status !== 'ok' && <div className="small">{t.advice}</div>}</td><td style={{ textAlign: 'right' }}><Chip tone={ht}>{hw}</Chip></td></tr>
    <tr><td><b>Slack</b><div className="small muted">alert messages</div></td><td style={{ textAlign: 'right' }}><Chip tone={i.slack?.configured ? 'ok' : ''}>{i.slack?.configured ? 'Set up' : 'Not set up'}</Chip></td></tr>
    <tr><td><b>Backups</b><div className="small muted">PostgreSQL + ChromaDB{b.last_success ? ` · last good backup ${b.last_success.replace('protego-', '')}` : ''}{b.ok === false && b.error ? ` · last attempt failed: ${b.error}` : ''}</div></td>
      <td style={{ textAlign: 'right' }}><Chip tone={b.ok === true ? 'ok' : b.ok === false ? 'bad' : 'warn'}>{b.ok === true ? 'Backed up' : b.ok === false ? 'Failed' : 'No backup yet'}</Chip></td></tr>
  </tbody></table></Card>;
}

// ------------------------------------------------------------ analyst (human in the loop)
export function Analyst() {
  const { profile, canWrite, ask, toast, authLost, user } = useApp();
  const [result, setResult] = useState(null);
  const p = usePoll(() => api('/analyst/queue'), []);
  if (!p.data) return <Wait {...p} />;
  const d = p.data;
  const send = async (path, body, ok) => { try { await api(path, { analyst: user, ...body }); toast(ok); p.reload(); } catch (e) { if (e.status === 401) authLost(); else toast(e.message, true); } };
  const review = async id => { const r = await ask({ title: 'Add a note', text: 'This also marks the incident as reviewed.', label: 'Note', button: 'Save note', required: true }); if (r) send(`/incidents/${enc(id)}/notes`, { note: r.value }, 'Note saved.'); };
  const fp = async id => { const r = await ask({ title: 'Mark as a false alarm?', text: 'The AI remembers this pattern and trusts similar alerts less.', label: 'Why is it a false alarm?', button: 'Mark false alarm', required: true }); if (r) send(`/incidents/${enc(id)}/false_positive`, { reason: r.value }, 'Marked as a false alarm.'); };
  return <>
    <Head title="Analyst Console" sub="Decide on risky actions, review what the AI did, and teach it"><span className="muted">Signed in as</span> <b>{profile?.display_name ?? user}</b> <Chip tone={profile?.can_approve ? 'ok' : ''}>{ROLE_LABEL[profile?.role] ?? 'Viewer'}</Chip></Head>
    <div className="card-h"><h2>Waiting for a decision ({d.pending.length})</h2></div>
    {result && <Card className="mb pop-in"><p><Chip tone={result.status === 'APPROVED' ? 'ok' : 'bad'}>{result.status === 'APPROVED' ? 'Approved' : 'Rejected'}</Chip> <IncLink id={result.incident_id} /> by {result.analyst_id}. {workflowText(result)}</p></Card>}
    {d.problem && <Card className="mb"><p className="t-bad">Approvals cannot be shown: {d.problem}</p></Card>}
    {d.pending.length ? d.pending.map(x => <DecisionCard key={x.approval_id} p={x} prefix={<><IncLink id={x.incident_id} /> · </>} onDone={r => { setResult(r); p.reload(); }} />)
      : <Card className="mb"><Empty title="Nothing to decide">When triage asks for a person, the incident stops here before any machine is changed.</Empty></Card>}
    <Card className="mb" title={`Needs review (${d.review.length})`} extra={<span className="small muted">Serious or timed out, and no analyst has looked yet</span>}>
      {d.review.length ? <div className="scroll"><table><thead><tr><th>Severity</th><th>Incident</th><th>Source</th><th>Target</th><th>Status</th><th>Found</th>{canWrite && <th />}</tr></thead><tbody>{d.review.map(i => <tr key={i.incident_id}><td><Sev s={i.severity} /></td><td className="grow">{i.rule_description ?? 'Unnamed rule'}<div className="small"><IncLink id={i.incident_id} /></div></td><td className="mono">{i.source_ip ?? '–'}</td><td>{i.hostname ?? '–'}</td><td><StatusChip s={i.status} /> <ApprovalChip s={i.approval_status} /></td><td><Time v={i.created_at} /></td>
        {canWrite && <td><div className="controls" style={{ flexWrap: 'nowrap' }}><button className="btn" onClick={() => review(i.incident_id)}>Add note</button><button className="btn" onClick={() => fp(i.incident_id)}>False alarm</button></div></td>}</tr>)}</tbody></table></div> : <Empty title="All reviewed">Nothing is waiting for review.</Empty>}</Card>
    <div className="grid"><Card className="c6" title="Analyst history"><Feed events={d.history.map(n => ({ kind: 'analyst', at: n.created_at, incident_id: n.incident_id, actor: n.analyst, text: n.note, extra: n.kind }))} none="Decisions and notes are recorded here." /></Card>
      <Card className="c6" title="Suggestions from the learning agent">{d.recommendations.length ? <ul className="feed">{d.recommendations.map((r, k) => <li key={k}><span className="d run" /><p><b>{r.rule_id}</b> {r.recommendation}</p><Time v={r.created_at} /></li>)}</ul> : <Empty title="No suggestions yet">They appear after incidents are learned.</Empty>}
        {d.false_positive_patterns.length > 0 && <><h3>Repeated false alarms</h3><table><tbody>{d.false_positive_patterns.map((x, k) => <tr key={k}><td className="mono">{x.source_ip ?? '–'}</td><td>Rule {x.rule_id ?? '–'}</td><td>{x.mitre_technique ?? ''}</td><td>{x.fp_count} times</td></tr>)}</tbody></table></>}</Card></div>
  </>;
}

// ------------------------------------------------------------ metrics
export function Metrics() {
  const [days, setDays] = useState(30);
  const p = usePoll(async () => {
    const [t, m, o, l] = await Promise.all([api(`/metrics/trend?days=${days}`), api(`/metrics/summary?days=${days}`), api(`/overview?hours=${days * 24}`), api(`/metrics/latency?days=${days}`).catch(() => null)]);
    return { t, m, o, l };
  }, [days]);
  if (!p.data) return <Wait {...p} />;
  const { t, m, o, l } = p.data, fpr = m.false_positive_rate;
  const opened = (t.volume ?? []).reduce((n, x) => n + +x.opened, 0), resolved = (t.volume ?? []).reduce((n, x) => n + +x.resolved, 0);
  return <>
    <Head title="Metrics" sub="Response performance and the threat landscape, from learned incidents">
      <select aria-label="Period" value={days} onChange={e => setDays(+e.target.value)}>{[[7, 'Last 7 days'], [30, 'Last 30 days'], [90, 'Last 90 days'], [365, 'Last year']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></Head>
    <Stats items={[
      { label: 'Mean time to detect', value: secs(m.avg_mttd_seconds), sub: 'MTTD · alert to incident', lead: true },
      { label: 'Mean time to respond', value: secs(m.avg_mttr_seconds), sub: `MTTR · verified in the lab · median ${secs(m.median_mttr_seconds)} · ${m.mttr_verified_count ?? 0} verified` },
      { label: 'False positive rate', value: fpr === null || fpr === undefined ? '–' : `${Math.round(fpr * 1000) / 10}%`, sub: `FPR · of ${m.incidents_measured ?? 0} measured incidents` },
      { label: 'Self-healing', value: (m.healing || []).reduce((n, x) => n + x.n, 0), sub: 'automatic recoveries', href: '#/system' },
    ]} />
    <div className="grid">
      <Card className="c4" title="MTTD per day"><TrendLine rows={t.days} field="mttd" fmt={secs} /></Card>
      <Card className="c4" title="MTTR per day"><TrendLine rows={t.days} field="mttr" fmt={secs} /></Card>
      <Card className="c4" title="False positive rate per day"><TrendLine rows={t.days} field="fp_rate" fmt={v => `${Math.round(v * 1000) / 10}%`} /></Card>
    </div>
    <Card className="mb" title="Incidents opened and resolved" extra={<div className="legend"><span><i style={{ background: 'var(--base)' }} />Opened<b className="num">{opened}</b></span><span><i style={{ background: 'var(--aqua)' }} />Resolved<b className="num">{resolved}</b></span></div>}>
      <Columns series={t.volume} keys={[['opened', 'Opened', 'var(--base)'], ['resolved', 'Resolved', 'var(--aqua)']]} none="No incidents in this period" width={1100} /></Card>
    <StageLatency l={l} />
    <Card title="Threat landscape" extra={<span className="small muted">Attacking IP → targeted host → ATT&amp;CK technique</span>}>
      <Topology links={o.topology?.links} />
      <div className="landscape">
        <div><h3>Techniques</h3><Bars rows={o.techniques} none="No techniques seen" /></div>
        <div><h3>Attacking IPs</h3><Bars rows={o.top_sources} none="No source IPs seen" /></div>
        <div><h3>Targeted hosts</h3><Bars rows={o.top_hosts} none="No hosts targeted" /></div>
      </div></Card>
    <p className="small muted" style={{ marginTop: 14 }}>MTTD and MTTR are recorded when an incident is learned, so open incidents are not yet included.</p>
  </>;
}

// Where the time goes, stage by stage, from incident_timings
const LAT_GROUPS = [['all', 'All incidents'], ['1-8', 'Severity 1–8'], ['9-10', 'Severity 9–10']];
export function StageLatency({ l }) {
  const [group, setGroup] = useState('all');
  if (!l) return null;
  const rows = (group === 'all' ? l.segments : l.by_severity?.[group]) ?? [];
  const target = { mttd: l.targets?.mttd, pipeline: l.targets?.pipeline, mttr: l.targets?.mttr };
  const tone = r => target[r.key] === undefined || r.p95 === null ? '' : (r.p95 <= target[r.key] ? 'ok' : 'bad');
  return <Card className="mb" title="Stage latency" extra={<select aria-label="Severity group" value={group} onChange={e => setGroup(e.target.value)}>{LAT_GROUPS.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select>}>
    {!l.incidents_with_timings ? <Empty>No stage timings recorded in this period</Empty> : <>
      <div className="scroll"><table><thead><tr><th>Stage</th><th>Incidents</th><th>Mean</th><th>Median</th><th>p90</th><th>p95</th><th>Max</th><th>Target</th></tr></thead><tbody>
        {rows.map(r => <tr key={r.key} className={['mttd', 'mttr'].includes(r.key) ? 'hl' : ''}><td className="grow">{['mttd', 'mttr', 'pipeline'].includes(r.key) ? <b>{r.label}</b> : r.label}</td>
          <td className="num">{r.n}</td><td>{secs(r.mean)}</td><td>{secs(r.median)}</td><td>{secs(r.p90)}</td><td>{secs(r.p95)}</td><td>{secs(r.max)}</td>
          <td>{target[r.key] !== undefined ? <Chip tone={tone(r)}>{`< ${secs(target[r.key])}`}</Chip> : ''}</td></tr>)}
      </tbody></table></div>
      <p className="small muted" style={{ marginTop: 10 }}>{l.incidents_with_timings} incidents with timings · {l.responded} with a response · {l.verified} verified in the lab. MTTR ends only when the Verification service confirms the action on the machine; the target column compares p95.</p></>}
  </Card>;
}

// ------------------------------------------------------------ users (admin)
const STATUS_CHIP = { active: ['Active', 'ok'], pending: ['Waiting for approval', 'warn'], disabled: ['Disabled', 'bad'] };
export function Users() {
  const { toast, ask, authLost, user } = useApp();
  const p = usePoll(() => api('/users'), []);
  const [busy, setBusy] = useState(null);
  if (!p.data) return <Wait {...p} />;
  const change = async (u, body, ok, confirm) => {
    if (confirm && !(await ask({ ...confirm, label: null }))) return;
    setBusy(u.username);
    try { await api(`/users/${enc(u.username)}`, body); toast(ok); p.reload(); }
    catch (e) { if (e.status === 401) authLost(); else toast(e.message, true); }
    finally { setBusy(null); }
  };
  const act = async (u, what, ok, confirm) => {
    if (!(await ask({ ...confirm, label: null }))) return;
    setBusy(u.username);
    try { await api(`/users/${enc(u.username)}/${what}`, {}); toast(ok); p.reload(); }
    catch (e) { if (e.status === 401) authLost(); else toast(e.message, true); }
    finally { setBusy(null); }
  };
  return <>
    <Head title="Users and Access" sub="Approve account requests and decide who can approve automated responses">{p.data.pending > 0 && <Chip tone="warn">{p.data.pending} waiting</Chip>}</Head>
    <Card><div className="scroll"><table><thead><tr><th>Person</th><th>Role</th><th>Status</th><th>Sign-in</th><th>Requested</th><th>Last sign-in</th><th /></tr></thead><tbody>{p.data.users.map(u => {
      const [st, tone] = STATUS_CHIP[u.status] ?? [u.status, ''], me = u.username === user;
      return <tr key={u.username} className={u.status === 'pending' ? 'hl' : ''}><td className="grow"><b>{u.display_name}</b> <span className="muted small">@{u.username}</span>{u.email && <div className="small muted">{u.email}</div>}{u.requested_note && <div className="small">“{u.requested_note}”</div>}</td>
        <td>{u.builtin ? <Chip>{ROLE_LABEL[u.role]} · .env</Chip> : <select aria-label={`Role of ${u.username}`} value={u.role} disabled={busy === u.username || me || u.auth_source === 'oidc'} title={u.auth_source === 'oidc' ? 'Set by the identity provider' : undefined} onChange={e => change(u, { role: e.target.value }, 'Role changed.', e.target.value !== 'viewer' && { title: `Make ${u.username} ${ROLE_LABEL[e.target.value].toLowerCase()}?`, text: e.target.value === 'admin' ? 'Administrators can manage every account and approve responses.' : 'Analysts can approve or reject automated responses on real machines.', button: 'Change role' })}>
          {Object.entries(ROLE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>}</td>
        <td><Chip tone={tone}>{st}</Chip>{u.can_approve && <div className="small muted">can approve</div>}</td>
        <td><span className="small">{u.auth_source === 'oidc' ? 'SSO' : u.builtin ? 'Password (.env)' : 'Password'}</span>{u.auth_source !== 'oidc' && <div><Chip tone={u.mfa_enabled ? 'ok' : ''}>{u.mfa_enabled ? 'MFA on' : 'No MFA'}</Chip></div>}</td>
        <td>{u.created_at ? <Time v={u.created_at} /> : '–'}</td><td>{u.last_login_at ? <Time v={u.last_login_at} /> : <span className="muted">never</span>}</td>
        <td>{!me && <div className="controls" style={{ flexWrap: 'nowrap' }}>
          {u.mfa_enabled && <button className="btn" disabled={busy === u.username} onClick={() => act(u, 'mfa_reset', `Two-step verification removed for ${u.username}.`, { title: `Reset two-step verification for ${u.username}?`, text: 'Use this when they lost their phone and recovery codes. They are signed out everywhere and can set it up again.', button: 'Reset', tone: 'danger' })}>Reset MFA</button>}
          {u.status === 'active' && <button className="btn" disabled={busy === u.username} onClick={() => act(u, 'sessions_revoke', `${u.username} was signed out everywhere.`, { title: `Sign ${u.username} out everywhere?`, text: 'Every session of this account ends now.', button: 'Sign out' })}>Sign out</button>}
          {!u.builtin && <>
          {u.status !== 'active' && <button className="btn primary" disabled={busy === u.username} onClick={() => change(u, { status: 'active' }, `${u.username} can now sign in.`)}>{u.status === 'pending' ? 'Approve' : 'Enable'}</button>}
          {u.status !== 'disabled' && <button className="btn danger" disabled={busy === u.username} onClick={() => change(u, { status: 'disabled' }, `${u.username} can no longer sign in.`, { title: `${u.status === 'pending' ? 'Decline' : 'Disable'} ${u.username}?`, text: 'They will not be able to sign in. You can enable the account later.', button: u.status === 'pending' ? 'Decline' : 'Disable', tone: 'danger' })}>{u.status === 'pending' ? 'Decline' : 'Disable'}</button>}</>}</div>}</td></tr>;
    })}</tbody></table></div></Card>
    <p className="small muted" style={{ marginTop: 12 }}>Built-in accounts come from DASHBOARD_ADMIN_PASSWORD and DASHBOARD_ANALYST_PASSWORD in .env. New sign-ups start as viewers and cannot sign in until approved here. SSO accounts get their role from the identity provider's groups.</p>
  </>;
}

// ------------------------------------------------------------ audit (admin)
const OUTCOME = { ok: 'ok', denied: 'bad', failed: 'bad', error: 'bad' };
export function Audit() {
  const [action, setAction] = useState('');
  const p = usePoll(() => api(`/audit?limit=300&action=${enc(action)}`), [action]);
  if (!p.data) return <Wait {...p} />;
  const actions = [...new Set(p.data.events.map(e => e.action))].sort();
  return <>
    <Head title="Audit Log" sub="Sign-ins, account changes, decisions and downloads. Passwords and tokens are never recorded.">
      <select aria-label="Action" value={action} onChange={e => setAction(e.target.value)}><option value="">All actions</option>{[...new Set([...actions, action].filter(Boolean))].map(a => <option key={a} value={a}>{words(a)}</option>)}</select></Head>
    <Card>{p.data.events.length ? <div className="scroll"><table><thead><tr><th>When</th><th>Who</th><th>Action</th><th>Target</th><th>Result</th><th>Detail</th><th>From</th></tr></thead><tbody>{p.data.events.map(e => <tr key={e.id}><td title={when(e.created_at)}><Time v={e.created_at} /></td><td><b>{e.actor ?? '–'}</b></td><td>{words(e.action)}</td>
      <td className="mono small">{/^INC/i.test(e.target ?? '') ? <IncLink id={e.target} /> : e.target ?? ''}</td><td><Chip tone={OUTCOME[e.outcome] ?? ''}>{e.outcome}</Chip></td><td className="small muted grow">{e.detail ?? ''}</td><td className="mono small">{e.client_ip ?? ''}</td></tr>)}</tbody></table></div>
      : <Empty title="No audit events yet">Events appear as people sign in and act.</Empty>}</Card>
  </>;
}
