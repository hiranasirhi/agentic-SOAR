import { useState, useRef, useEffect } from 'react';
import { api, secs, band, SEV, AGENT_JOB, isLLM, ago } from '../lib/api.js';
import { usePoll, useApp } from '../lib/hooks.js';
import { Head, Card, Kpi, HoursSelect, Feed, PageSkeleton, LoadError, Chip, Sev, IncLink, Empty } from '../ui/ui.jsx';
import { SeverityChart, Donut, Bars, Gauge, Topology } from '../ui/charts.jsx';
import { IconBox } from '../ui/icons.jsx';
import { health, agentState, PipelineFlow, AlertTable } from './common.jsx';

export default function Overview() {
  const { hours, setHours } = useApp();
  const [shown, setShown] = useState(new Set(['critical', 'medium', 'low']));
  const [open, setOpen] = useState(false);
  const pop = useRef(null);
  useEffect(() => {
    if (!open) return;
    const off = e => { if (!pop.current?.contains(e.target)) setOpen(false); };
    document.addEventListener('click', off); return () => document.removeEventListener('click', off);
  }, [open]);
  const { data, error } = usePoll(async () => {
    const [o, s, a, m, h, act, r] = await Promise.all([api(`/overview?hours=${hours}`), api('/system'), api('/alerts/live?limit=100'),
      api(`/metrics/summary?days=${hours ? hours / 24 : 3650}`), api('/health/agents'), api(`/agents/activity?hours=${hours}&limit=60`), api('/reasoning?limit=40')]);
    return { o, s, a, m, h, act, r };
  }, [hours]);
  if (!data) return error ? <LoadError error={error} /> : <PageSkeleton />;
  const { o, s, a, m, h, act, r } = data;
  const hl = health(s), agents = h.agents ?? [], online = agents.filter(x => x.alive).length;
  const alerts = a.alerts.filter(x => shown.has(band(x.severity ?? 0))).slice(0, 8);
  const toggle = k => setShown(p => { const n = new Set(p); n.has(k) ? n.delete(k) : n.add(k); return n; });
  const resolvedShare = o.total_incidents ? o.resolved_total / o.total_incidents : null;
  const critical = (r.decisions ?? []).filter(d => (d.severity ?? 0) >= 9).slice(0, 3);
  const fpr = m.false_positive_rate === null || m.false_positive_rate === undefined ? null : Math.round(m.false_positive_rate * 1000) / 10;
  return <>
    {error && <div className="offline-inline">Live update failed ({error.message}). Showing the last data.</div>}
    <Head title="Security Operations Overview" sub="Live incidents, agents and automated responses across the PROTEGO pipeline">
      <HoursSelect value={hours} onChange={setHours} />
      <div ref={pop} style={{ position: 'relative' }}><button className="btn primary" onClick={() => setOpen(!open)} aria-expanded={open}>Filter</button>
        {open && <div className="pop pop-in"><b>Show severity</b>{SEV.map(k => <label key={k[0]}><input type="checkbox" checked={shown.has(k[0])} onChange={() => toggle(k[0])} /><i className="dot" style={{ background: k[2], margin: 0 }} />{k[1]}</label>)}</div>}</div>
    </Head>
    {o.pending_approvals > 0 && <div className="approval row banner rise"><div className="row"><div><h2>{o.pending_approvals} incident{o.pending_approvals > 1 ? 's' : ''} waiting for a decision</h2><p className="muted">Response and containment stay on hold until an analyst decides.</p></div><a className="btn primary" href="#/analyst">Review now</a></div></div>}
    <div className="grid stagger">
      <Kpi label="Total Incidents" value={o.total_incidents} sub="detected in this period" icon="incidents" href="#/incidents" lead />
      <Kpi label="Open Incidents" value={o.active_incidents} sub={`${o.unassigned_active ?? 0} without an owner`} icon="alert" iconTone="i-alert" href="#/incidents?status=active" tone={o.active_incidents ? 't-warn' : ''} />
      <Kpi label="Critical Incidents" value={o.critical_active} sub={`open now · ${o.critical_total} in this period`} icon="shield" iconTone="i-heart" href="#/incidents?sev=critical" tone={o.critical_active ? 't-bad' : ''} />
      <Kpi label="Resolved Incidents" value={o.resolved_total} sub={`closed in this period · ${o.false_positive_total} false alarms`} icon="check" iconTone="i-check" href="#/incidents?status=closed" />
      <Kpi label="Active Agents" value={`${online}/${agents.length}`} sub={online < agents.length ? `${agents.length - online} not reporting` : 'all sending heartbeats'} icon="agents" iconTone="i-check" href="#/agents" tone={online < agents.length ? 't-warn' : ''} />
      <Kpi label="Mean Time to Detect" value={secs(m.avg_mttd_seconds)} sub={`MTTD · ${m.incidents_measured ?? 0} incidents measured`} icon="timer" iconTone="i-timer" href="#/metrics" />
      <Kpi label="Mean Time to Respond" value={secs(m.avg_mttr_seconds)} sub={`MTTR · median ${secs(m.median_mttr_seconds)}`} icon="timer" iconTone="i-timer" href="#/metrics" />
      <Kpi label="False Positive Rate" value={fpr === null ? '–' : `${fpr}%`} sub="FPR · marked by analysts or the AI" icon="check" iconTone="i-alert" href="#/metrics" />
    </div>
    <div className="grid">
      <Card className="c4" title="Incident health" extra={<Chip tone={hl.chip}>Platform {hl.word.toLowerCase()}</Chip>}>
        <Gauge value={resolvedShare} label="incidents resolved" sub={o.total_incidents ? `${o.resolved_total} of ${o.total_incidents} incidents in this period are closed` : 'No incidents in this period'} />
        <div className="kv" style={{ marginTop: 14 }}>
          <span>Open, critical</span><b className={`num ${o.critical_active ? 't-bad' : ''}`}>{o.critical_active}</b>
          <span>Open, high (7–8)</span><b className="num">{o.high_active ?? 0}</b>
          <span>Waiting for approval</span><b className={`num ${o.pending_approvals ? 't-warn' : ''}`}>{o.pending_approvals}</b>
          <span>Platform</span><b className={hl.tone}>{hl.sub}</b></div>
      </Card>
      <Card className="c8" title="Incident relationships" extra={<span className="small muted">Attacker → host → technique, from stored incidents</span>}><Topology links={o.topology?.links} /></Card>
    </div>
    <div className="grid">
      <Card className="c8" title="Incident volume" extra={<div className="legend">{SEV.filter(k => shown.has(k[0])).map(k => <span key={k[0]}><i style={{ background: k[2] }} />{k[1]}</span>)}<span><i style={{ background: '#9fb7b2' }} />Resolved</span></div>}>
        <SeverityChart series={o.severity_series} size={o.bucket_seconds} shown={shown} /></Card>
      <Card className="c4" title="Agent execution status"><Donut states={o.task_states} /></Card>
    </div>
    <div className="grid"><Card className="c12" title="What the platform is doing now" extra={<span className="small muted">Counts since Kafka started, up to 5,000 messages per step</span>}><PipelineFlow s={s} /></Card></div>
    <div className="grid">
      <Card className="c7" title="Agent health" extra={<a href="#/agents">Details</a>}>
        <div className="agent-mini">{agents.map(x => {
          const [st, tone, why] = agentState(x, act), g = act.agents?.find(y => y.agent === x.agent);
          return <a key={x.agent} className="am" href="#/agents" title={why}><IconBox name={x.agent} /><div><b>{x.agent}</b><small className="muted">{g?.last_at ? `${g.last_action ? g.last_action.replace(/_/g, ' ') + ', ' : ''}${ago(g.last_at)}` : AGENT_JOB[x.agent] ?? ''}</small></div><Chip tone={tone}>{st}</Chip></a>;
        })}</div></Card>
      <Card className="c5" title="Recent activity"><Feed events={o.activity} /></Card>
    </div>
    <div className="grid">
      <Card className="c7" title="Live alerts from Wazuh" extra={<a href="#/incidents/alerts">See all</a>}><AlertTable alerts={alerts} connected={a.stream.connected} /></Card>
      <Card className="c5" title="Critical incident reasoning" extra={<span className="small muted">Severity 9–10</span>}>
        {critical.length ? critical.map(d => <a key={d.incident_id + d.created_at} className="crit-row" href={`#/incident/${encodeURIComponent(d.incident_id)}?focus=reasoning`}>
          <div className="controls"><Sev s={d.severity} /><b style={{ flex: 1 }}>{d.rule_description ?? d.incident_id}</b><Chip tone={isLLM(d) ? 'ok' : 'warn'}>{isLLM(d) ? 'LLM plan' : 'Fallback rules'}</Chip></div>
          <p className="small clamp3">{d.reasoning_summary ?? 'No reasoning recorded.'}</p><span className="small muted">{ago(d.created_at)} · read the full reasoning ›</span></a>)
          : <Empty title="No critical incidents">Reasoning for severity 9–10 incidents appears here.</Empty>}
      </Card>
    </div>
    <div className="grid">
      <Card className="c4" title="Attack techniques"><Bars rows={o.techniques} none="No techniques seen" /></Card>
      <Card className="c4" title="Top attacking IPs"><Bars rows={o.top_sources} none="No source IPs seen" /></Card>
      <Card className="c4" title="Most targeted hosts"><Bars rows={o.top_hosts} none="No hosts targeted" /></Card>
    </div>
  </>;
}
