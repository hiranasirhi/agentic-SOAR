// The analyst's first screen: current situation only. Detailed analytics live
// on Metrics (MTTD/MTTR/FPR, threat landscape), Agent Health (task outcomes),
// System (pipeline) and Incidents (live alerts).
import { api, ago, words, SEV, AGENT_JOB } from '../lib/api.js';
import { usePoll, useApp } from '../lib/hooks.js';
import { Head, Card, Stats, HoursSelect, Feed, PageSkeleton, LoadError } from '../ui/ui.jsx';
import { SeverityChart } from '../ui/charts.jsx';
import { health, agentState } from './common.jsx';

const ALL = new Set(['critical', 'medium', 'low']);

export default function Overview() {
  const { hours, setHours } = useApp();
  const { data, error } = usePoll(async () => {
    const [o, s, h, act] = await Promise.all([api(`/overview?hours=${hours}`), api('/system'), api('/health/agents'), api(`/agents/activity?hours=${hours}&limit=60`)]);
    return { o, s, h, act };
  }, [hours]);
  if (!data) return error ? <LoadError error={error} /> : <PageSkeleton />;
  const { o, s, h, act } = data;
  const hl = health(s), agents = h.agents ?? [];
  const states = agents.map(a => agentState(a, act));
  const failed = states.filter(x => x[1] === 'bad').length, warn = states.filter(x => x[1] === 'warn').length;
  const totals = Object.fromEntries(['critical', 'medium', 'low', 'resolved'].map(k => [k, (o.severity_series ?? []).reduce((n, p) => n + (p[k] ?? 0), 0)]));
  return <>
    {error && <div className="offline-inline">Live update failed ({error.message}). Showing the last data.</div>}
    <Head title="Overview" sub="The current security situation, updated every 10 seconds."><HoursSelect value={hours} onChange={setHours} /></Head>

    <Stats items={[
      { label: 'Platform health', value: hl.word, sub: hl.sub, tone: hl.tone, dot: hl.chip, href: '#/system', lead: true },
      { label: 'Open incidents', value: o.active_incidents, sub: `${o.unassigned_active ?? 0} without an owner`, href: '#/incidents?status=active' },
      { label: 'Critical and high', value: (o.critical_active ?? 0) + (o.high_active ?? 0), sub: `${o.critical_active} critical · ${o.high_active ?? 0} high, still open`, tone: o.critical_active ? 't-bad' : o.high_active ? 't-warn' : '', href: '#/incidents?sev=critical' },
      { label: 'Pending approvals', value: o.pending_approvals, sub: o.pending_approvals ? 'actions on hold, review now' : 'nothing on hold', tone: o.pending_approvals ? 't-warn' : '', href: '#/analyst' },
    ]} />

    <div className="grid">
      <Card className="c8" title="Incidents over time" extra={<div className="legend">
        {SEV.map(k => <span key={k[0]}><i style={{ background: k[2] }} />{k[1].split(' ')[0]}<b className="num">{totals[k[0]]}</b></span>)}
        <span><i style={{ background: 'var(--muted)' }} />Resolved<b className="num">{totals.resolved}</b></span></div>}>
        <SeverityChart series={o.severity_series} size={o.bucket_seconds} shown={ALL} height={380} />
      </Card>
      <Card className="c4" title="Agent health" extra={<span className="small muted">{failed ? <span className="t-bad">{failed} unavailable</span> : warn ? <span className="t-warn">{warn} degraded</span> : 'All healthy'}</span>}>
        <div className="agent-list">{agents.map((x, i) => {
          const [st, tone, why] = states[i], g = act.agents?.find(y => y.agent === x.agent);
          return <a key={x.agent} className="al-row" href="#/agents" title={why}><span className={`dot-s ${tone}`} />
            <div><b>{x.agent}</b><small>{g?.last_at ? `${words(g.last_action)}, ${ago(g.last_at)}` : AGENT_JOB[x.agent] ?? ''}</small></div>
            <span className="al-state">{st}</span></a>;
        })}</div>
        <p className="small" style={{ marginTop: 12 }}><a href="#/agents">Agent details and task outcomes ›</a></p>
      </Card>
    </div>

    <Card title="Recent activity" extra={<span className="small muted">Detections, decisions, responses, learning and self-healing</span>}>
      <Feed events={(o.activity ?? []).slice(0, 10)} />
    </Card>
  </>;
}
