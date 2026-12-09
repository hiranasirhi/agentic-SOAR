import { useEffect, useState } from 'react';
import { api, enc, SEV, STATUS } from '../lib/api.js';
import { usePoll, useApp, go } from '../lib/hooks.js';
import { Head, Card, HoursSelect, Sev, Time, Chip, StatusChip, ApprovalChip, IncLink, Empty, PageSkeleton, LoadError } from '../ui/ui.jsx';
import { AlertTable, Owner } from './common.jsx';

const PAGE = 25;
const Tabs = ({ which }) => <div className="seg" role="tablist"><a role="tab" aria-selected={which === 'list'} className={which === 'list' ? 'on' : ''} href="#/incidents">Incident queue</a><a role="tab" aria-selected={which === 'alerts'} className={which === 'alerts' ? 'on' : ''} href="#/incidents/alerts">Live alerts</a></div>;
const RANGE = { critical: '&min_severity=9', medium: '&min_severity=4&max_severity=8', low: '&max_severity=3' };

export default function Incidents({ query }) {
  const { hours, setHours, user } = useApp();
  const [f, setF] = useState(() => ({ q: query.get('q') ?? '', status: query.get('status') ?? '', sev: query.get('sev') ?? '', sort: 'newest', owner: '', page: 0 }));
  const [q, setQ] = useState(f.q);
  useEffect(() => { const t = setTimeout(() => setF(x => x.q === q ? x : { ...x, q, page: 0 }), 300); return () => clearTimeout(t); }, [q]);
  useEffect(() => { const nq = query.get('q'); if (nq !== null && nq !== f.q) { setQ(nq); setF(x => ({ ...x, q: nq, page: 0 })); } }, [query.get('q')]); // eslint-disable-line
  const set = (k, v) => setF(x => ({ ...x, [k]: v, page: 0 }));
  const owner = f.owner === 'mine' ? user : f.owner === 'none' ? 'none' : '';
  const { data, error, at } = usePoll(() => api(`/incidents?limit=${PAGE}&offset=${f.page * PAGE}&hours=${hours}&status=${enc(f.status)}&q=${enc(f.q)}&sort=${f.sort}&assigned=${enc(owner)}${RANGE[f.sev] ?? ''}`), [f, hours, owner]);
  return <>
    <Head title="Incident Queue" sub="Every attack the detection engine found, and what was done about it. Refreshes every 10 seconds."><Tabs which="list" /></Head>
    <Card>
      <div className="card-h"><div className="controls">
        <input className="field" type="search" value={q} onChange={e => setQ(e.target.value)} placeholder="ID, IP, host, user, technique…" aria-label="Filter incidents" />
        <select aria-label="Severity" value={f.sev} onChange={e => set('sev', e.target.value)}><option value="">Any severity</option>{SEV.map(k => <option key={k[0]} value={k[0]}>{k[1]}</option>)}</select>
        <select aria-label="Status" value={f.status} onChange={e => set('status', e.target.value)}><option value="">Any status</option><option value="active">Open (not closed)</option>{Object.entries(STATUS).map(([k, v]) => <option key={k} value={k}>{v[0]}</option>)}</select>
        <select aria-label="Owner" value={f.owner} onChange={e => set('owner', e.target.value)}><option value="">Anyone</option><option value="mine">Assigned to me</option><option value="none">Unassigned</option></select>
        <select aria-label="Sort" value={f.sort} onChange={e => set('sort', e.target.value)}><option value="newest">Newest first</option><option value="oldest">Oldest first</option><option value="severity">Highest severity</option></select>
        <HoursSelect value={hours} onChange={setHours} /></div>
        <span className="muted small">{data ? `${data.total} found` : ''}{at && <span className="live-dot" title={`Updated ${new Date(at).toLocaleTimeString()}`}> · live</span>}</span></div>
      {!data ? (error ? <LoadError error={error} /> : <PageSkeleton />) : !data.incidents.length ? <Empty title="No incidents match">Change the filters or wait for a new detection.</Empty> :
        <div className="scroll"><table className="queue"><thead><tr><th>Severity</th><th>Incident</th><th>Technique</th><th>Source</th><th>Target</th><th>Status</th><th>Owner</th><th>Detected</th><th>Updated</th></tr></thead><tbody>
          {data.incidents.map(i => <tr key={i.incident_id} className="go row-in" tabIndex={0} onClick={e => { if (!e.target.closest('a')) go(`#/incident/${enc(i.incident_id)}`); }} onKeyDown={e => { if (e.key === 'Enter') go(`#/incident/${enc(i.incident_id)}`); }}>
            <td><Sev s={i.severity} /></td><td className="grow">{i.rule_description ?? 'Unnamed rule'}<div className="small"><IncLink id={i.incident_id} /></div></td>
            <td>{i.mitre_technique ?? '–'}<div className="small muted">{i.mitre_tactic ?? ''}</div></td><td className="mono">{i.source_ip ?? '–'}</td><td>{i.hostname ?? i.destination_ip ?? '–'}</td>
            <td><div className="chips"><StatusChip s={i.status} /> <ApprovalChip s={i.approval_status} /> {i.false_positive && <Chip>False alarm</Chip>}</div></td>
            <td><Owner who={i.assigned_to} /></td><td><Time v={i.detected_at ?? i.created_at} /></td><td><Time v={i.learned_at ?? i.closed_at ?? i.assigned_at ?? i.created_at} /></td></tr>)}</tbody></table></div>}
      {data && data.total > PAGE && <div className="pager"><button className="btn" disabled={!f.page} onClick={() => setF(x => ({ ...x, page: x.page - 1 }))}>Previous</button><span className="muted">Page {f.page + 1} of {Math.ceil(data.total / PAGE)}</span><button className="btn" disabled={(f.page + 1) * PAGE >= data.total} onClick={() => setF(x => ({ ...x, page: x.page + 1 }))}>Next</button></div>}
    </Card>
  </>;
}

export function Alerts() {
  const { data, error } = usePoll(() => api('/alerts/live?limit=300'), []);
  return <>
    <Head title="Live Alerts" sub="Raw alerts as they leave the enricher. Only suspicious ones become incidents."><Tabs which="alerts" /></Head>
    {!data ? (error ? <LoadError error={error} /> : <PageSkeleton />) : <Card title={`${data.alerts.length} latest alerts`} extra={data.stream.connected ? <Chip tone="run">Connected</Chip> : <Chip tone="bad">Not connected</Chip>}><AlertTable alerts={data.alerts} connected={data.stream.connected} /></Card>}
  </>;
}
