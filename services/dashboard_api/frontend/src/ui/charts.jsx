// SVG charts drawn from real API data only. Hover details use data-tip
// (one global tooltip, see Tooltip in main.jsx).
import { date, when, SEV, taskMeta, secs } from '../lib/api.js';
import { Empty } from './ui.jsx';

const GRID = '#1b3331';

export function SeverityChart({ series, size, shown, resolved = true }) {
  const keys = SEV.filter(s => shown.has(s[0]));
  const lines = [...keys, ...(resolved ? [['resolved', 'Resolved', '#9fb7b2', '1 3']] : [])];
  const W = 820, H = 260, L = 38, R = 14, T = 12, B = 34;
  if (!series?.length) return <Empty title="No incidents in this period">The chart fills in as incidents are detected.</Empty>;
  const peak = Math.max(1, ...series.flatMap(p => lines.map(k => p[k[0]] ?? 0)));
  const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000].find(s => peak / s <= 5) ?? Math.ceil(peak / 5);
  const max = Math.max(step * Math.ceil(peak / step), step);
  const x = i => L + (series.length < 2 ? 0.5 : i / (series.length - 1)) * (W - L - R);
  const y = v => T + (1 - v / max) * (H - T - B);
  const label = t => size >= 86400 ? date(t).toLocaleDateString([], { day: 'numeric', month: 'short' }) : date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const every = Math.ceil(series.length / 8), ticks = [];
  for (let v = 0; v <= max; v += step) ticks.push(v);
  const colW = (W - L - R) / Math.max(1, series.length - 1);
  const crit = keys.find(k => k[0] === 'critical');
  return <svg className="chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Incidents over time by severity">
    <defs><linearGradient id="g-crit" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor="#ff5d6c" stopOpacity=".28" /><stop offset="1" stopColor="#ff5d6c" stopOpacity="0" /></linearGradient></defs>
    {ticks.map(v => <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={GRID} /><text x={L - 8} y={y(v) + 4} textAnchor="end">{v}</text></g>)}
    {series.map((p, i) => i % every === 0 && <text key={i} x={x(i)} y={H - 12} textAnchor="middle">{label(p.t)}</text>)}
    {crit && <path className="draw-fade" d={`M${x(0)},${y(0)} ${series.map((p, i) => `L${x(i)},${y(p.critical)}`).join(' ')} L${x(series.length - 1)},${y(0)} Z`} fill="url(#g-crit)" />}
    {[...lines].reverse().map(k => <g key={k[0]}>
      <polyline className={k[3] ? undefined : 'draw'} fill="none" stroke={k[2]} strokeWidth="2" strokeLinejoin="round" strokeDasharray={k[3] || undefined} points={series.map((p, i) => `${x(i)},${y(p[k[0]] ?? 0)}`).join(' ')} />
      {series.map((p, i) => (p[k[0]] ?? 0) > 0 && <circle key={i} cx={x(i)} cy={y(p[k[0]])} r="4" fill={k[2]} stroke="#0b1a19" strokeWidth="2" />)}
    </g>)}
    {series.map((p, i) => <rect key={i} x={x(i) - colW / 2} y={T} width={colW} height={H - T - B} fill="transparent" data-tip={`${when(p.t)}|${lines.map(k => `${k[1]}: ${p[k[0]] ?? 0}`).join('|')}`} />)}
  </svg>;
}

export function Donut({ states, unit = 'tasks', meta = taskMeta, none }) {
  const order = Object.keys(states || {}).filter(k => states[k]);
  const total = order.reduce((n, k) => n + states[k], 0);
  if (!total) return <Empty title={none ?? 'No agent tasks yet'}>Results appear here when the first incident is planned.</Empty>;
  const R = 70, C = 2 * Math.PI * R; let off = 0;
  const pct = k => Math.round(states[k] / total * 1000) / 10;
  return <div className="donut"><svg viewBox="0 0 190 190" role="img" aria-label={`${unit} by result`}>
    <circle cx="95" cy="95" r={R} fill="none" stroke={GRID} strokeWidth="28" />
    {order.map(k => {
      const len = states[k] / total * C, gap = order.length > 1 ? 2 : 0;
      const el = <circle key={k} className="arc" cx="95" cy="95" r={R} fill="none" stroke={meta(k)[2]} strokeWidth="28" strokeDasharray={`${Math.max(len - gap, 1)} ${C}`} strokeDashoffset={-off} transform="rotate(-90 95 95)" data-tip={`${meta(k)[0]}|${states[k]} ${unit} (${pct(k)}%)`} />;
      off += len; return el;
    })}
    <text x="95" y="95" textAnchor="middle" style={{ fontSize: 28, fontWeight: 600, fill: '#e6f2ef' }}>{total}</text>
    <text x="95" y="114" textAnchor="middle" style={{ fontSize: 12, fill: '#86a29d' }}>{unit}</text></svg>
    <ul>{order.map(k => <li key={k}><span><i className="dot" style={{ background: meta(k)[2] }} />{meta(k)[0]}</span><span className="num muted">{pct(k)}%</span></li>)}</ul></div>;
}

export function Bars({ rows, none }) {
  if (!rows?.length) return <Empty title={none}>Nothing recorded in this period.</Empty>;
  const max = Math.max(...rows.map(r => r.n));
  return <div className="bars">{rows.map(r => <div key={r.name} className="bar" data-tip={`${r.name}${r.tactic ? ' · ' + r.tactic : ''}|${r.n} incidents`}>
    <span>{r.name}{r.tactic && <small className="muted"> {r.tactic}</small>}</span><div className="track"><div className="fill" style={{ width: `${r.n / max * 100}%` }} /></div><span className="num">{r.n}</span></div>)}</div>;
}

// Stacked daily columns; keys: [key, label, color]
export function Columns({ series, keys, none = 'No activity in this period' }) {
  if (!series?.length) return <Empty title={none}>Bars appear once there is activity.</Empty>;
  const W = 560, H = 190, L = 30, B = 26, T = 8, slot = (W - L) / series.length, bw = Math.min(34, slot * .56);
  const peak = Math.max(1, ...series.map(p => keys.reduce((n, k) => n + (+p[k[0]] || 0), 0)));
  const y = v => (H - B - T) * v / peak;
  const every = Math.ceil(series.length / 10);
  return <svg className="chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Activity per day">
    {[0, .5, 1].map(f => <g key={f}><line x1={L} x2={W} y1={H - B - y(peak * f)} y2={H - B - y(peak * f)} stroke={GRID} /><text x={L - 6} y={H - B - y(peak * f) + 4} textAnchor="end">{Math.round(peak * f)}</text></g>)}
    {series.map((p, i) => {
      let base = 0; const cx = L + slot * i + slot / 2;
      return <g key={i}>{keys.map(k => { const v = +p[k[0]] || 0, h = y(v); base += h; return v ? <rect key={k[0]} className="grow-up" x={cx - bw / 2} y={H - B - base} width={bw} height={Math.max(h - 1.5, 1)} rx="3" fill={k[2]} /> : null; })}
        {i % every === 0 && <text x={cx} y={H - 8} textAnchor="middle">{date(p.t).toLocaleDateString([], { day: 'numeric', month: 'short' })}</text>}
        <rect x={cx - slot / 2} y={T} width={slot} height={H - B - T} fill="transparent" data-tip={`${date(p.t).toLocaleDateString([], { dateStyle: 'medium' })}|${keys.map(k => `${k[1]}: ${+p[k[0]] || 0}`).join('|')}`} /></g>;
    })}
  </svg>;
}

// Line of one numeric field over days (MTTD, MTTR, FP rate)
export function TrendLine({ rows, field, color = 'var(--accent)', fmt = v => v, none = 'Not measured yet' }) {
  const pts = (rows || []).filter(r => r[field] !== null && r[field] !== undefined);
  if (!pts.length) return <Empty title={none}>Values appear after incidents are closed and learned.</Empty>;
  const W = 520, H = 150, L = 8, R = 8, T = 14, B = 22;
  const max = Math.max(...pts.map(p => +p[field])) || 1;
  const x = i => L + (pts.length < 2 ? .5 : i / (pts.length - 1)) * (W - L - R);
  const y = v => T + (1 - v / max) * (H - T - B);
  const d = pts.map((p, i) => `${i ? 'L' : 'M'}${x(i)},${y(+p[field])}`).join(' ');
  return <svg className="chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`${field} trend`}>
    <line x1={L} x2={W - R} y1={H - B} y2={H - B} stroke={GRID} />
    <path d={`${d} L${x(pts.length - 1)},${H - B} L${x(0)},${H - B} Z`} fill={color} opacity=".1" />
    <path className="draw" d={d} fill="none" stroke={color} strokeWidth="2" />
    {pts.map((p, i) => <g key={i}><circle cx={x(i)} cy={y(+p[field])} r="3.5" fill={color} />
      <rect x={x(i) - 10} y={T} width="20" height={H - T - B} fill="transparent" data-tip={`${date(p.t).toLocaleDateString([], { dateStyle: 'medium' })}|${fmt(+p[field])}${p.measured ? ` · ${p.measured} incidents` : ''}`} /></g>)}
    <text x={L} y={H - 6}>{date(pts[0].t).toLocaleDateString([], { day: 'numeric', month: 'short' })}</text>
    <text x={W - R} y={H - 6} textAnchor="end">{date(pts.at(-1).t).toLocaleDateString([], { day: 'numeric', month: 'short' })}</text>
  </svg>;
}

// Half-circle gauge for a 0..1 share
export function Gauge({ value, label, sub }) {
  const v = value === null || value === undefined ? null : Math.max(0, Math.min(1, value));
  const R = 80, C = Math.PI * R;
  const tone = v === null ? '#4a625e' : v >= .8 ? 'var(--green)' : v >= .5 ? 'var(--amber)' : 'var(--red)';
  return <div className="gauge"><svg viewBox="0 0 200 118" role="img" aria-label={`${label}: ${v === null ? 'no data' : Math.round(v * 100) + '%'}`}>
    <defs><linearGradient id="g-gauge" x1="0" x2="1"><stop offset="0" stopColor="#ff5d6c" /><stop offset=".5" stopColor="#f5a524" /><stop offset="1" stopColor="#36d69a" /></linearGradient></defs>
    <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke={GRID} strokeWidth="14" strokeLinecap="round" />
    {v !== null && <path className="gauge-arc" d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="url(#g-gauge)" strokeWidth="14" strokeLinecap="round" strokeDasharray={`${v * C} ${C}`} />}
    <text x="100" y="86" textAnchor="middle" style={{ fontSize: 34, fontWeight: 600, fill: '#e6f2ef' }}>{v === null ? '–' : Math.round(v * 100)}<tspan style={{ fontSize: 15, fill: '#86a29d' }}>{v === null ? '' : '%'}</tspan></text>
    <text x="100" y="108" textAnchor="middle" style={{ fontSize: 12, fill: tone }}>{label}</text>
  </svg>{sub && <p className="small muted" style={{ textAlign: 'center' }}>{sub}</p>}</div>;
}

// Attacker IP -> host -> technique, three columns, from stored incidents only.
export function Topology({ links }) {
  if (!links?.length) return <Empty title="No relationships yet">Links between attacking IPs, targeted hosts and techniques appear as incidents are detected.</Empty>;
  const col = k => [...new Map(links.map(l => [l[k] ?? 'unmapped', 0])).keys()].slice(0, 9);
  const srcs = col('src'), hosts = col('host'), techs = col('tech');
  const W = 640, rowH = 38, H = Math.max(srcs.length, hosts.length, techs.length) * rowH + 30;
  const X = [90, 320, 550];
  const yOf = (arr, v) => 26 + (arr.indexOf(v) + .5) * ((H - 30) / arr.length);
  const color = sev => sev >= 9 ? '#ff5d6c' : sev >= 4 ? '#f5a524' : '#2ee6c1';
  const node = (x, y, text, kind, active) => <g key={kind + text} className="topo-node" transform={`translate(${x},${y})`}>
    <circle r="11" fill="#0b1a19" stroke={active ? '#2ee6c1' : '#24423f'} strokeWidth="1.6" />
    <circle r="4" fill={kind === 'src' ? '#ff5d6c' : kind === 'host' ? '#2ee6c1' : '#9a8cf0'} />
    <text x={kind === 'src' ? -18 : 18} y="4" textAnchor={kind === 'src' ? 'end' : 'start'} style={{ fontSize: 11, fill: '#c4d8d4' }}>{String(text).length > 24 ? String(text).slice(0, 23) + '…' : text}</text></g>;
  const act = (k, v) => links.some(l => (l[k] ?? 'unmapped') === v && l.active);
  return <svg className="chart topo" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Attacker, host and technique relationships">
    {[['Attacking IP', 0], ['Targeted host', 1], ['ATT&CK technique', 2]].map(([t, i]) => <text key={t} x={X[i]} y="12" textAnchor="middle" style={{ fontSize: 10.5, fill: '#5c7672', letterSpacing: 1 }}>{t.toUpperCase()}</text>)}
    {links.filter(l => srcs.includes(l.src) && hosts.includes(l.host)).map((l, i) => {
      const y1 = yOf(srcs, l.src), y2 = yOf(hosts, l.host), t = l.tech ?? 'unmapped', y3 = techs.includes(t) ? yOf(techs, t) : null;
      return <g key={i} data-tip={`${l.src} → ${l.host}${l.tech ? ' · ' + l.tech : ''}|${l.n} incident${l.n > 1 ? 's' : ''}, highest severity ${l.sev ?? '?'}${l.active ? '|still active' : ''}`}>
        <path className={`topo-link ${l.active ? 'live' : ''}`} d={`M${X[0]},${y1} C${X[0] + 110},${y1} ${X[1] - 110},${y2} ${X[1]},${y2}`} stroke={color(l.sev)} strokeWidth={Math.min(1 + l.n, 4)} fill="none" />
        {y3 !== null && <path className="topo-link" d={`M${X[1]},${y2} C${X[1] + 110},${y2} ${X[2] - 110},${y3} ${X[2]},${y3}`} stroke="#3a5a56" strokeWidth={Math.min(1 + l.n, 4)} fill="none" />}
      </g>;
    })}
    {srcs.map(v => node(X[0], yOf(srcs, v), v, 'src', act('src', v)))}
    {hosts.map(v => node(X[1], yOf(hosts, v), v, 'host', act('host', v)))}
    {techs.map(v => node(X[2], yOf(techs, v), v, 'tech', act('tech', v)))}
  </svg>;
}
export { secs };
