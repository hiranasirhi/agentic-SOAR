// Alert fields are written by attackers (user names, commands, URLs), so every
// value put in a page goes through html`...`, which escapes it.
class Safe { constructor(s) { this.s = s; } toString() { return this.s; } }
export const esc = v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const show = v => v instanceof Safe ? v.s : Array.isArray(v) ? v.map(show).join('') : v === false ? '' : esc(v);
export const html = (parts, ...vals) => new Safe(parts.reduce((out, p, i) => out + p + (i < vals.length ? show(vals[i]) : ''), ''));

export async function api(path, body) {
  const opt = body === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Protego': '1' }, body: JSON.stringify(body),
  };
  const r = await fetch('/api' + path, opt);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    let msg = data.detail ?? `Request failed (${r.status})`;
    if (typeof msg !== 'string') msg = JSON.stringify(msg);
    throw Object.assign(new Error(msg), { status: r.status });
  }
  return data;
}

// The backend stores UTC without a time zone marker.
export function date(v) {
  if (!v) return null;
  const d = new Date(/[zZ]$|[+-]\d\d:?\d\d$/.test(v) ? v : v + 'Z');
  return isNaN(d) ? null : d;
}
export function ago(v) {
  const d = date(v); if (!d) return '–';
  const s = (Date.now() - d) / 1000;
  if (s < 10) return 'just now';
  if (s < 60) return `${Math.floor(s / 10) * 10}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
export const when = v => date(v)?.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) ?? '–';
export const time = v => html`<time title="${when(v)}">${ago(v)}</time>`;
export function secs(v) {
  if (v === null || v === undefined) return '–';
  if (v < 0.1) return 'under 0.1s';
  if (v < 60) return `${v < 10 ? Math.round(v * 10) / 10 : Math.round(v)}s`;
  if (v < 3600) return `${Math.floor(v / 60)}m ${Math.round(v % 60)}s`;
  return `${Math.round(v / 360) / 10}h`;
}
export const words = v => String(v ?? '–').replace(/_/g, ' ');
export const band = s => s >= 9 ? 'critical' : s >= 4 ? 'medium' : 'low';
export const sev = s => html`<span class="sev ${band(s ?? 0)}" title="Severity ${s ?? '?'} of 10">${s ?? '?'}</span>`;
export const chip = (text, tone = '') => html`<span class="chip ${tone}">${text}</span>`;
export const empty = (title, text) => html`<div class="empty"><b>${title}</b>${text}</div>`;

const TASK = {
  completed: ['Completed', 'ok', '#36d69a'], running: ['Running', 'run', '#2ee6c1'], pending: ['Pending', 'warn', '#f5a524'],
  failed: ['Failed', 'bad', '#ff5d6c'], held: ['Stopped by approval', '', '#9a8cf0'],
  skipped: ['Skipped for safety', '', '#6f8a85'], cancelled: ['Cancelled', '', '#4a625e'],
};
export const taskMeta = s => TASK[s] ?? [words(s), '', '#6f8a85'];
export const taskChip = s => chip(taskMeta(s)[0], taskMeta(s)[1]);
export const STATUS = { open: ['Open', 'warn'], dispatched: ['Agents working', 'run'], closed: ['Closed', 'ok'], learned: ['Closed and learned', 'ok'] };
export const statusChip = s => chip(...(STATUS[s] ?? [words(s), 'run']));
export const approvalChip = s => !s ? '' : chip(...({
  pending: ['Waiting for analyst', 'warn'], approved: ['Approved', 'ok'], rejected: ['Rejected', 'bad'], timeout: ['Timed out', 'bad'],
}[s] ?? [words(s), '']));

// ---------------------------------------------------------------- charts
export const SEV = [['critical', 'Critical (9–10)', 'var(--critical)', ''], ['medium', 'Medium–high (4–8)', 'var(--medium)', '7 4'], ['low', 'Low (1–3)', 'var(--low)', '2 4']];

export function lineChart(series, size, shown) {
  const W = 820, H = 270, L = 38, R = 14, T = 12, B = 34;
  const keys = SEV.filter(s => shown.has(s[0]));
  const peak = Math.max(1, ...series.flatMap(p => keys.map(k => p[k[0]])));
  const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000].find(s => peak / s <= 5) ?? Math.ceil(peak / 5);
  const max = Math.max(step * Math.ceil(peak / step), step);
  const x = i => L + (series.length < 2 ? 0.5 : i / (series.length - 1)) * (W - L - R);
  const y = v => T + (1 - v / max) * (H - T - B);
  const label = t => size >= 86400 ? date(t).toLocaleDateString([], { day: 'numeric', month: 'short' })
    : date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const every = Math.ceil(series.length / 8);
  const ticks = []; for (let v = 0; v <= max; v += step) ticks.push(v);
  const colW = (W - L - R) / Math.max(1, series.length - 1);
  return html`<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Number of incidents over time by severity">
    ${ticks.map(v => html`<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="#1b3331"/><text x="${L - 8}" y="${y(v) + 4}" text-anchor="end">${v}</text>`)}
    ${series.map((p, i) => i % every === 0 && html`<text x="${x(i)}" y="${H - 12}" text-anchor="middle">${label(p.t)}</text>`)}
    ${[...keys].reverse().map(k => html`<polyline fill="none" stroke="${k[2]}" stroke-width="2" stroke-linejoin="round" stroke-dasharray="${k[3]}" points="${series.map((p, i) => `${x(i)},${y(p[k[0]])}`).join(' ')}"/>
      ${series.map((p, i) => p[k[0]] > 0 && html`<circle cx="${x(i)}" cy="${y(p[k[0]])}" r="4.5" fill="${k[2]}" stroke="#0b1a19" stroke-width="2"/>`)}`)}
    ${series.map((p, i) => html`<rect x="${x(i) - colW / 2}" y="${T}" width="${colW}" height="${H - T - B}" fill="transparent" data-tip="${when(p.t)}|${keys.map(k => `${k[1]}: ${p[k[0]]}`).join('|')}"/>`)}
  </svg>`;
}

export function donut(states) {
  const order = Object.keys(TASK).filter(k => states[k]);
  const total = order.reduce((n, k) => n + states[k], 0);
  if (!total) return empty('No agent tasks yet', 'Tasks appear here when the first incident is planned.');
  const R = 70, C = 2 * Math.PI * R; let off = 0;
  const pct = k => Math.round(states[k] / total * 1000) / 10;
  return html`<div class="donut"><svg viewBox="0 0 190 190" role="img" aria-label="Agent tasks by result">
    ${order.map(k => { const len = states[k] / total * C, gap = order.length > 1 ? 2 : 0;
      const arc = html`<circle cx="95" cy="95" r="${R}" fill="none" stroke="${taskMeta(k)[2]}" stroke-width="30" stroke-dasharray="${Math.max(len - gap, 1)} ${C}" stroke-dashoffset="${-off}" transform="rotate(-90 95 95)" data-tip="${taskMeta(k)[0]}|${states[k]} tasks (${pct(k)}%)"/>`;
      off += len; return arc; })}
    <text x="95" y="95" text-anchor="middle" style="font-size:28px;font-weight:600;fill:#e6f2ef">${total}</text>
    <text x="95" y="114" text-anchor="middle" style="font-size:12px;fill:#86a29d">tasks</text></svg>
    <ul>${order.map(k => html`<li><span><i class="dot" style="background:${taskMeta(k)[2]}"></i>${taskMeta(k)[0]}</span><span class="num muted">${pct(k)}%</span></li>`)}</ul></div>`;
}

export function bars(rows, none) {
  if (!rows?.length) return empty(none, 'Nothing recorded in this period.');
  const max = Math.max(...rows.map(r => r.n));
  return html`<div class="bars">${rows.map(r => html`<div class="bar" data-tip="${r.name}${r.tactic ? ' · ' + r.tactic : ''}|${r.n} incidents"><span>${r.name}${r.tactic ? html` <small class="muted">${r.tactic}</small>` : ''}</span><div class="track"><div class="fill" style="width:${r.n / max * 100}%"></div></div><span class="num">${r.n}</span></div>`)}</div>`;
}

const I = (d, k = '') => new Safe(`<span class="ico ${k && 'i-' + k}" aria-hidden="true"><svg viewBox="0 0 24 24">${d}</svg></span>`);
export const icons = {
  incidents: I('<path d="M12 3 20 6v6c0 5-3.500 7.500-8 9-4.500-1.500-8-4-8-9V6z"/><path d="M12 8v5m0 3v.1"/>'),
  alert: I('<path d="M12 4 21 20H3z"/><path d="M12 10v4m0 3v.1"/>', 'alert'),
  heart: I('<path d="M12 20S4 15 4 9.500A4.200 4.200 0 0 1 12 7.500a4.200 4.200 0 0 1 8 2c0 5.500-8 10.500-8 10.500z"/>', 'heart'),
  check: I('<circle cx="12" cy="12" r="8.500"/><path d="m8 12.500 3 3 5-6"/>', 'check'),
  triage: I('<path d="M4 5h16l-6 8v6l-4-2v-4z"/>'),
  investigation: I('<circle cx="11" cy="11" r="6.500"/><path d="m16 16 4.500 4.500"/>'),
  response: I('<path d="M13 3 5 14h6l-1 7 8-11h-6z"/>'),
  containment: I('<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>'),
  notification: I('<path d="M6 17V11a6 6 0 0 1 12 0v6l2 2H4zM10 21h4"/>'),
  learning: I('<path d="m3 9 9-5 9 5-9 5z"/><path d="M7 12v4c3 2.500 7 2.500 10 0v-4"/>'),
  timer: I('<circle cx="12" cy="13" r="7.500"/><path d="M12 9v4l3 2M10 3h4"/>', 'timer'),
  dashboard: I('<rect x="4" y="4" width="7" height="7" rx="2"/><rect x="13" y="4" width="7" height="7" rx="2"/><rect x="4" y="13" width="7" height="7" rx="2"/><rect x="13" y="13" width="7" height="7" rx="2"/>'),
  agents: I('<rect x="6" y="7" width="12" height="11" rx="3"/><path d="M12 3v4M9.500 12h.01M14.500 12h.01M3 12v2M21 12v2"/>'),
  verification: I('<path d="M12 3 20 6v6c0 5-3.500 7.500-8 9-4.500-1.500-8-4-8-9V6z"/><path d="m8.500 12 2.500 2.500 4.500-5"/>'),
  system: I('<path d="M3 12h4l3-7 4 14 3-7h4"/>'),
  analyst: I('<circle cx="10" cy="8" r="4"/><path d="M3 20c.700-3.500 3.300-5.500 7-5.500 1.400 0 2.700.300 3.700.900M15 19l2 2 4-4.500"/>'),
  database: I('<ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v6c0 1.700 3.100 3 7 3s7-1.300 7-3V6M5 12v6c0 1.700 3.100 3 7 3s7-1.300 7-3v-6"/>'),
  vector: I('<circle cx="6" cy="6" r="2"/><circle cx="18" cy="8" r="2"/><circle cx="8" cy="18" r="2"/><circle cx="17" cy="17" r="2"/><path d="m7.800 6.600 8.300 1M6.300 8l1.500 8M9.900 17.800l5.100-.600M17.600 10l-.400 5"/>'),
  search: I('<circle cx="11" cy="11" r="6.500"/><path d="m16 16 4.500 4.500"/>'),
};
export const svgIcon = {
  download: new Safe('<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v11m-4.500-4.500L12 15l4.500-4.500M5 19h14"/></svg>'),
};

// Stacked daily columns; series rows: { t, <key>: n }. keys: [key, label, color].
export function columns(series, keys) {
  if (!series?.length) return empty('No activity in this period', 'Bars appear once the learning agent works.');
  const W = 560, H = 190, L = 30, B = 26, T = 8, slot = (W - L) / series.length, bw = Math.min(34, slot * .56);
  const peak = Math.max(1, ...series.map(p => keys.reduce((n, k) => n + (+p[k[0]] || 0), 0)));
  const y = v => (H - B - T) * v / peak;
  return html`<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Learning activity per day">
    ${[0, .5, 1].map(f => html`<line x1="${L}" x2="${W}" y1="${H - B - y(peak * f)}" y2="${H - B - y(peak * f)}" stroke="#1b3331"/><text x="${L - 6}" y="${H - B - y(peak * f) + 4}" text-anchor="end">${Math.round(peak * f)}</text>`)}
    ${series.map((p, i) => { let base = 0; const cx = L + slot * i + slot / 2;
      return html`${keys.map(k => { const v = +p[k[0]] || 0, h = y(v); base += h; return v ? html`<rect x="${cx - bw / 2}" y="${H - B - base}" width="${bw}" height="${Math.max(h - 1.5, 1)}" rx="3" fill="${k[2]}"/>` : ''; })}
        <text x="${cx}" y="${H - 8}" text-anchor="middle">${date(p.t).toLocaleDateString([], { day: 'numeric', month: 'short' })}</text>
        <rect x="${cx - slot / 2}" y="${T}" width="${slot}" height="${H - B - T}" fill="transparent" data-tip="${date(p.t).toLocaleDateString([], { dateStyle: 'medium' })}|${keys.map(k => `${k[1]}: ${+p[k[0]] || 0}`).join('|')}"/>`; })}
  </svg>`;
}
