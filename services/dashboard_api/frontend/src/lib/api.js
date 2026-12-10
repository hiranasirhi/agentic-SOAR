// API access and formatting. React escapes every value it renders, so alert
// fields written by attackers (user names, commands, URLs) stay plain text.

export class ApiError extends Error {
  constructor(message, status, fields) { super(message); this.status = status; this.fields = fields; }
}

export async function api(path, body) {
  const opt = body === undefined ? {} : {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Protego': '1' }, body: JSON.stringify(body),
  };
  let r;
  try { r = await fetch('/api' + path, { credentials: 'same-origin', ...opt }); }
  catch { throw new ApiError('PROTEGO cannot be reached. Check your connection.', 0); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    let d = data.detail ?? `Request failed (${r.status})`, fields;
    if (d && typeof d === 'object' && !Array.isArray(d)) { fields = d.fields; d = d.message ?? JSON.stringify(d); }
    if (Array.isArray(d)) d = d.map(x => x.msg ?? String(x)).join('; ');
    throw new ApiError(String(d), r.status, fields);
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
export function secs(v) {
  if (v === null || v === undefined || isNaN(v)) return '–';
  v = +v;
  if (v < 0.1) return 'under 0.1s';
  if (v < 60) return `${v < 10 ? Math.round(v * 10) / 10 : Math.round(v)}s`;
  if (v < 3600) return `${Math.floor(v / 60)}m ${Math.round(v % 60)}s`;
  return `${Math.round(v / 360) / 10}h`;
}
export const ms = v => v === null || v === undefined ? '' : v < 1000 ? `${Math.round(v)} ms` : secs(v / 1000);
export const words = v => String(v ?? '–').replace(/_/g, ' ');
export const band = s => s >= 9 ? 'critical' : s >= 4 ? 'medium' : 'low';
export const pct = (a, b) => b ? `${Math.round(a / b * 100)}%` : '–';
export const enc = encodeURIComponent;

export const TASK = {
  completed: ['Completed', 'ok', 'var(--ok)'], running: ['Running', 'run', 'var(--aqua)'], pending: ['Pending', 'warn', 'var(--warn)'],
  failed: ['Failed', 'bad', 'var(--bad)'], held: ['Stopped by approval', '', 'var(--violet)'],
  skipped: ['Skipped for safety', '', '#8a8f94'], cancelled: ['Cancelled', '', 'var(--base)'],
};
export const taskMeta = s => TASK[s] ?? [words(s), '', '#8a8f94'];
export const STATUS = { open: ['Open', 'warn'], dispatched: ['Agents working', 'run'], closed: ['Closed', 'ok'], learned: ['Closed and learned', 'ok'] };
export const APPROVAL_CHIP = { pending: ['Waiting for analyst', 'warn'], approved: ['Approved', 'ok'], rejected: ['Rejected', 'bad'], timeout: ['Timed out', 'bad'] };
export const SEV = [['critical', 'Critical (9–10)', 'var(--critical)', ''], ['medium', 'Medium–high (4–8)', 'var(--medium)', '7 4'], ['low', 'Low (1–3)', 'var(--low)', '2 4']];
export const HOURS = [[24, 'Last 24 hours'], [168, 'This week'], [720, 'This month'], [0, 'All time']];
export const ROLE_LABEL = { admin: 'Administrator', analyst: 'Analyst', viewer: 'Viewer' };
export const AGENT_JOB = {
  triage: 'Confirms how serious it is', investigation: 'Gathers evidence and threat intel', response: 'Acts on the attacked machine',
  containment: 'Blocks the attacker on every VM', notification: 'Writes the report and alerts people', learning: 'Learns from closed incidents',
};
export const isLLM = d => !/fallback/i.test(d?.reasoning_summary ?? '');
export const POLL_MS = 10000;
