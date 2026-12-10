import { Fragment } from 'react';
import { ago, when, words, band, taskMeta, STATUS, APPROVAL_CHIP, HOURS, enc } from '../lib/api.js';
import { useCountUp } from '../lib/hooks.js';
import { Icon } from './icons.jsx';

export const Chip = ({ children, tone = '', title }) => <span className={`chip ${tone}`} title={title}>{children}</span>;
export const Sev = ({ s }) => <span className={`sev ${band(s ?? 0)}`} title={`Severity ${s ?? '?'} of 10`}>{s ?? '?'}</span>;
export const Time = ({ v }) => <time dateTime={v ?? undefined} title={when(v)}>{ago(v)}</time>;
export const Empty = ({ title, children }) => <div className="empty"><b>{title}</b>{children}</div>;
export const TaskChip = ({ s }) => <Chip tone={taskMeta(s)[1]}>{taskMeta(s)[0]}</Chip>;
export const StatusChip = ({ s }) => { const [t, tone] = STATUS[s] ?? [words(s), 'run']; return <Chip tone={tone}>{t}</Chip>; };
export const ApprovalChip = ({ s }) => { if (!s) return null; const [t, tone] = APPROVAL_CHIP[s] ?? [words(s), '']; return <Chip tone={tone}>{t}</Chip>; };
export const IncLink = ({ id }) => <a className="mono" href={`#/incident/${enc(id)}`}>{id}</a>;

export function Head({ title, sub, children }) {
  return <div className="head rise"><div><h1>{title}</h1>{sub && <p>{sub}</p>}</div><div className="controls">{children}</div></div>;
}
export function Card({ title, extra, className = '', children, style }) {
  return <section className={`card ${className}`} style={style}>{(title || extra) && <div className="card-h">{title && <h2>{title}</h2>}{extra}</div>}{children}</section>;
}
/** Several headline figures in one panel, separated by dividers. */
export function Stats({ items }) {
  return <div className="stats stagger" style={{ '--n': items.length }}>{items.map(it => <Stat key={it.label} {...it} />)}</div>;
}
function Stat({ label, value, sub, href, tone = '', lead, dot }) {
  const shown = useCountUp(value);
  const Tag = href ? 'a' : 'div';
  return <Tag className={`stat-i ${lead ? 'lead' : ''}`} href={href}>
    <div className="label">{dot && <span className={`dot-s ${dot}`} />}{label}</div>
    <div className={`value num ${tone}`}>{shown ?? '–'}</div>{sub && <div className="sub">{sub}</div>}
    {href && <Icon name="arrow" size={14} className="go" />}
  </Tag>;
}
export function HoursSelect({ value, onChange }) {
  return <select aria-label="Time period" value={value} onChange={e => onChange(+e.target.value)}>
    {HOURS.map(([v, t]) => <option key={v} value={v}>{t}</option>)}
  </select>;
}
export function Dl({ rows }) {
  const r = rows.filter(([, v]) => v !== null && v !== undefined && v !== '' && v !== false);
  if (!r.length) return null;
  return <dl>{r.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>)}</dl>;
}

export function Skeleton({ rows = 3 }) {
  return <div className="skel" aria-busy="true" aria-label="Loading">{Array.from({ length: rows }, (_, i) => <div key={i} className="skel-line" style={{ width: `${92 - i * 13}%` }} />)}</div>;
}
export function PageSkeleton() {
  return <div aria-busy="true" aria-label="Loading">
    <div className="skel-head"><div className="skel-line" style={{ width: 280, height: 30 }} /><div className="skel-line" style={{ width: 380 }} /></div>
    <div className="grid">{[0, 1, 2, 3].map(i => <div key={i} className="card c3" style={{ height: 118 }}><Skeleton rows={3} /></div>)}</div>
    <div className="grid"><div className="card c8" style={{ height: 300 }}><Skeleton rows={6} /></div><div className="card c4" style={{ height: 300 }}><Skeleton rows={6} /></div></div>
  </div>;
}
export function LoadError({ error }) {
  return <div className="card" style={{ marginTop: 8 }}><p className="t-bad">Cannot load live data: {error?.message ?? 'unknown error'}.</p><p className="small muted" style={{ marginTop: 6 }}>PROTEGO keeps trying every 10 seconds.</p></div>;
}

const ANALYST = { note: 'added a note', approved: 'approved the actions', rejected: 'rejected the actions', false_positive: 'marked a false alarm', assigned: 'changed the owner' };
const LEARN_STAGE = { embedding_indexed: 'stored an embedding in ChromaDB', retrieval: 'retrieved past incidents', learned: 'finished learning an incident', fp_pattern_stored: 'stored a false-alarm pattern', failed: 'learning step failed' };
export { ANALYST };
export function feedLine(e) {
  switch (e.kind) {
    case 'incident': return [+e.extra >= 9 ? 'bad' : 'warn', <><b>Incident detected:</b> {e.text ?? 'unnamed rule'} (severity {e.extra ?? '?'})</>];
    case 'plan': return ['run', <><b>Orchestrator planned a response.</b> {e.text ?? ''}</>];
    case 'action_ok': return ['ok', <><b>{words(e.actor)}</b> finished: {words(e.text)}</>];
    case 'action_fail': return ['bad', <><b>{words(e.actor)}</b> failed: {words(e.text)}{e.extra && <span className="muted"> ({words(e.extra)})</span>}</>];
    case 'analyst': return ['run', <><b>{e.actor}</b> {ANALYST[e.extra] ?? words(e.extra)}{e.text && <>: {e.text}</>}</>];
    case 'healing': return ['ok', <><b>Self-healing</b> {words(e.text)}: {e.actor}{e.extra && ` (${(+e.extra).toFixed(1)}s)`}</>];
    case 'verify_ok': return ['ok', <><b>Verified</b> {words(e.actor)} on {e.text}</>];
    case 'verify_fail': return ['bad', <><b>Verification failed</b> for {words(e.actor)} on {e.text}</>];
    case 'learn_ok': return ['run', <><b>Learning</b> {LEARN_STAGE[e.text] ?? words(e.text)}{e.extra && <span className="muted"> · {e.extra}</span>}</>];
    case 'learn_fail': return ['bad', <><b>Learning</b> {words(e.text)} failed{e.extra && <span className="muted"> · {e.extra}</span>}</>];
    default: return ['', words(e.kind)];
  }
}
export function Feed({ events, none, max }) {
  if (!events?.length) return <Empty title="Nothing has happened yet">{none ?? 'Activity appears here as it happens.'}</Empty>;
  return <ul className="feed" style={max ? { maxHeight: max } : undefined}>{events.map((e, i) => {
    const [tone, text] = feedLine(e);
    return <li key={`${e.kind}-${e.at}-${i}`}><span className={`d ${tone}`} /><p>{text}{e.incident_id && <> <a className="small" href={`#/incident/${enc(e.incident_id)}`}>open</a></>}</p><Time v={e.at} /></li>;
  })}</ul>;
}
