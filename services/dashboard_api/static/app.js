import { html, api, ago, when, time, secs, words, band, sev, chip, empty, taskMeta, taskChip, statusChip, approvalChip, STATUS, SEV, lineChart, donut, bars, columns, icons, svgIcon, date } from './lib.js';

const $ = s => document.querySelector(s);
const main = $('#main');
const state = { hours: 720, shown: new Set(['critical', 'medium', 'low']), filterOpen: false, q: '', status: '', sev: '', page: 0, user: '', login: false };
const PAGE = 25;
const enc = encodeURIComponent;
const HOURS = [[24, 'Last 24 hours'], [168, 'This week'], [720, 'This month'], [0, 'All time']];
const hoursSelect = () => html`<select data-set="hours" aria-label="Time period">${HOURS.map(([v, t]) => html`<option value="${v}" ${v === state.hours ? 'selected' : ''}>${t}</option>`)}</select>`;
const head = (title, sub, controls = '') => html`<div class="head"><div><h1>${title}</h1><p>${sub}</p></div><div class="controls">${controls}</div></div>`;
const kpi = ({ label, value, sub, icon, href, lead, tone = '' }) => html`<a class="card kpi c3 ${lead ? 'lead' : ''}" href="${href}"><div class="label">${label}</div><div class="value ${tone}">${value}</div><div class="sub">${sub}</div>${icon}</a>`;
const incLink = id => html`<a class="mono" href="#/incident/${enc(id)}">${id}</a>`;

// ------------------------------------------------------------ shared logic
function health(s) {
  const core = [], links = [];
  if (s.orchestrator?.status !== 'running') core.push('orchestrator');
  if (s.orchestrator?.status === 'running' && s.orchestrator?.kafka?.connected === false) core.push('Kafka');
  if (s.postgres?.state === 'down') core.push('database');
  if (!s.watchdog_alive) core.push('watchdog');
  if (s.pipeline?.heartbeat?.ok === false) core.push('pipeline');
  (s.agents || []).filter(a => !a.alive).forEach(a => core.push(`${a.agent} agent`));
  (s.dependencies?.items || []).filter(d => d.state === 'down' || d.state === 'degraded').forEach(d => links.push(d.name));
  if (core.length) return { word: 'Degraded', tone: 't-bad', sub: `Problem: ${core.join(', ')}`, core, links };
  if (links.length) return { word: 'Attention', tone: 't-warn', sub: `${links.length} outside connection${links.length > 1 ? 's' : ''} not ready`, core, links };
  if (!s.dependencies?.checked_at) return { word: 'Checking', tone: 't-blue', sub: 'Testing outside connections', core, links };
  return { word: 'Stable', tone: 't-ok', sub: 'No problems found', core, links };
}

function pipelineFlow(s) {
  const c = s.pipeline_stages?.counts || {}, lag = s.pipeline?.lag || {};
  const ok = !!s.pipeline_stages?.stream?.connected;
  const alive = (s.agents || []).filter(a => a.alive).length;
  const orch = s.orchestrator?.status === 'running';
  const nodes = [
    ['Wazuh alerts', c['raw-alerts'], 'received', ok],
    ['Normalizer', c['normalized-events'], `${lag['raw-alerts:normalizer-group'] ?? '?'} waiting`, ok],
    ['Enricher', c['enriched-events'], `${lag['normalized-events:enricher-group'] ?? '?'} waiting`, ok],
    ['Detection', c['incidents'], 'became incidents', ok],
    ['LLM orchestrator', s.active_plans, 'plans running', orch],
    ['Agents', `${alive}/${(s.agents || []).length}`, 'online', alive === (s.agents || []).length],
    ['Self-healing', s.watchdog_alive ? 'On' : 'Off', 'watchdog', s.watchdog_alive],
  ];
  return html`<div class="flow">${nodes.map(([n, v, t, good]) => html`<div class="node ${good ? '' : 'down'}"><b>${n}</b><div class="n num">${v ?? '–'}</div><small>${t}</small></div>`)}</div>`;
}

const ANALYST = { note: 'added a note', approved: 'approved the actions', rejected: 'rejected the actions', false_positive: 'marked a false alarm' };
function feed(events, none) {
  if (!events?.length) return empty('Nothing has happened yet', none ?? 'Activity appears here as it happens.');
  const line = e => ({
    incident: [+e.extra >= 9 ? 'bad' : 'warn', html`<b>Incident found:</b> ${e.text ?? 'unnamed rule'} (severity ${e.extra ?? '?'})`],
    plan: ['run', html`<b>Orchestrator planned a response.</b> ${e.text ?? ''}`],
    action_ok: ['ok', html`<b>${words(e.actor)}</b> finished: ${words(e.text)}`],
    action_fail: ['bad', html`<b>${words(e.actor)}</b> failed: ${words(e.text)}${e.extra ? html` <span class="muted">(${words(e.extra)})</span>` : ''}`],
    analyst: ['run', html`<b>${e.actor}</b> ${ANALYST[e.extra] ?? words(e.extra)}${e.text ? html`: ${e.text}` : ''}`],
    healing: ['ok', html`<b>Watchdog</b> ${words(e.text)}: ${e.actor}${e.extra ? ` (${secs(+e.extra)})` : ''}`],
    verify_ok: ['ok', html`<b>Verified</b> ${words(e.actor)} on ${e.text}`],
    verify_fail: ['bad', html`<b>Verification failed</b> for ${words(e.actor)} on ${e.text}`],
  }[e.kind] ?? ['', html`${words(e.kind)}`]);
  return html`<ul class="feed">${events.map(e => { const [tone, text] = line(e); return html`<li><span class="d ${tone}"></span><p>${text}${e.incident_id ? html` <a class="small" href="#/incident/${enc(e.incident_id)}">open</a>` : ''}</p>${time(e.at)}</li>`; })}</ul>`;
}

function alertTable(alerts, connected) {
  if (!alerts.length) return connected ? empty('No alerts yet', 'New Wazuh alerts show up here within seconds.') : empty('Alert stream is not connected', 'Check Kafka in System Health.');
  return html`<div class="scroll"><table><thead><tr><th>Level</th><th>Alert</th><th>Host</th><th>Source IP</th><th>User</th><th>Result</th><th>Time</th></tr></thead><tbody>
    ${alerts.map(a => html`<tr><td>${sev(a.severity)}</td><td class="grow">${a.rule_description ?? '–'}<div class="small muted">Rule ${a.rule_id ?? '–'}${a.mitre_technique ? ` · ${a.mitre_technique}` : ''}</div></td><td>${a.hostname ?? '–'}</td><td class="mono">${a.source_ip ?? '–'}</td><td>${a.username ?? '–'}</td>
      <td>${a.incident_id ? html`<a href="#/incident/${enc(a.incident_id)}">Became an incident</a>` : html`<span class="muted">No incident</span>`}</td><td>${time(a.timestamp)}</td></tr>`)}</tbody></table></div>`;
}

function incidentTable(rows) {
  if (!rows.length) return empty('No incidents match', 'Change the filters or wait for a new detection.');
  return html`<div class="scroll"><table><thead><tr><th>Severity</th><th>Incident</th><th>Technique</th><th>Source</th><th>Target</th><th>Status</th><th>Found</th></tr></thead><tbody>
    ${rows.map(i => html`<tr class="go" data-go="#/incident/${enc(i.incident_id)}"><td>${sev(i.severity)}</td><td class="grow">${i.rule_description ?? 'Unnamed rule'}<div class="small">${incLink(i.incident_id)}</div></td>
      <td>${i.mitre_technique ?? '–'}<div class="small muted">${i.mitre_tactic ?? ''}</div></td><td class="mono">${i.source_ip ?? '–'}</td><td>${i.hostname ?? i.destination_ip ?? '–'}</td>
      <td>${statusChip(i.status)} ${approvalChip(i.approval_status)} ${i.false_positive ? chip('False alarm') : ''}</td><td>${time(i.created_at)}</td></tr>`)}</tbody></table></div>`;
}

// ------------------------------------------------------------ views
const dashboard = {
  load: async () => {
    const [o, s, a, m] = await Promise.all([api(`/overview?hours=${state.hours}`), api('/system'), api('/alerts/live?limit=100'), api(`/metrics/summary?days=${state.hours ? state.hours / 24 : 3650}`)]);
    return { o, s, a, m };
  },
  render: ({ o, s, a, m }) => {
    const h = health(s), agents = s.agents || [], online = agents.filter(x => x.alive).length;
    const alerts = a.alerts.filter(x => state.shown.has(band(x.severity ?? 0))).slice(0, 8);
    const filter = html`${hoursSelect()}<button class="btn primary" data-act="filter" aria-expanded="${state.filterOpen}">Filter</button>
      ${state.filterOpen ? html`<div class="pop"><b>Show severity</b>${SEV.map(k => html`<label><input type="checkbox" data-sev="${k[0]}" ${state.shown.has(k[0]) ? 'checked' : ''}><i class="dot" style="background:${k[2]};margin:0"></i>${k[1]}</label>`)}</div>` : ''}`;
    return html`${head('Incident Dashboard', 'AI-driven security operations and incident orchestration', filter)}
    ${o.pending_approvals > 0 ? html`<div class="approval row"><div class="row"><div><h2>${o.pending_approvals} incident${o.pending_approvals > 1 ? 's' : ''} waiting for your decision</h2><p class="muted">Response and containment stay on hold until an analyst decides.</p></div><a class="btn primary" href="#/analyst">Review now</a></div></div>` : ''}
    <div class="grid">
      ${kpi({ label: 'Active Incidents', value: o.active_incidents, sub: `${o.total_incidents} in this period`, icon: icons.incidents, href: '#/incidents', lead: true })}
      ${kpi({ label: 'Critical Alerts', value: o.critical_active, sub: `open now, ${o.critical_total} in this period`, icon: icons.alert, href: '#/incidents', tone: o.critical_active ? 't-bad' : '' })}
      ${kpi({ label: 'System Health', value: h.word, sub: h.sub, icon: icons.heart, href: '#/system', tone: h.tone })}
      ${kpi({ label: 'Active Agents', value: `${online} of ${agents.length}`, sub: 'agents online', icon: icons.check, href: '#/agents', tone: online < agents.length ? 't-warn' : '' })}
    </div>
    <div class="grid"><section class="card c12"><div class="card-h"><h2>What the platform is doing now</h2><span class="small muted">Counts since Kafka started, up to 5,000 messages per step</span></div>${pipelineFlow(s)}</section></div>
    <div class="grid">
      <section class="card c8"><div class="card-h"><h2>Incident Severity</h2><div class="legend">${SEV.filter(k => state.shown.has(k[0])).map(k => html`<span><i style="background:${k[2]}"></i>${k[1]}</span>`)}</div></div>${lineChart(o.severity_series, o.bucket_seconds, state.shown)}</section>
      <section class="card c4"><div class="card-h"><h2>Agent Execution Status</h2></div>${donut(o.task_states)}</section>
    </div>
    <div class="grid">
      ${kpi({ label: 'Time to Detect', value: secs(m.avg_mttd_seconds), sub: 'average', icon: icons.timer, href: '#/incidents' })}
      ${kpi({ label: 'Time to Respond', value: secs(m.avg_mttr_seconds), sub: `average, middle value ${secs(m.median_mttr_seconds)}`, icon: icons.timer, href: '#/incidents' })}
      ${kpi({ label: 'False Alarm Rate', value: m.false_positive_rate === null ? '–' : `${Math.round(m.false_positive_rate * 1000) / 10}%`, sub: `of ${m.incidents_measured} measured incidents`, icon: icons.check, href: '#/analyst' })}
      ${kpi({ label: 'Self-Healing', value: (m.healing || []).reduce((n, x) => n + x.n, 0), sub: 'recoveries in this period', icon: icons.heart, href: '#/system' })}
    </div>
    <div class="grid">
      <section class="card c8"><div class="card-h"><h2>Live alerts from Wazuh</h2><a href="#/incidents/alerts">See all</a></div>${alertTable(alerts, a.stream.connected)}</section>
      <section class="card c4"><div class="card-h"><h2>Latest activity</h2></div>${feed(o.activity)}</section>
    </div>
    <div class="grid">
      <section class="card c4"><div class="card-h"><h2>Attack techniques</h2></div>${bars(o.techniques, 'No techniques seen')}</section>
      <section class="card c4"><div class="card-h"><h2>Top attacking IPs</h2></div>${bars(o.top_sources, 'No source IPs seen')}</section>
      <section class="card c4"><div class="card-h"><h2>Most targeted hosts</h2></div>${bars(o.top_hosts, 'No hosts targeted')}</section>
    </div>`;
  },
};

const tabs = which => html`<a class="btn ${which === 'list' ? 'primary' : ''}" href="#/incidents">Incidents</a><a class="btn ${which === 'alerts' ? 'primary' : ''}" href="#/incidents/alerts">Live alerts</a>`;
const incidents = {
  load: () => {
    const range = { critical: '&min_severity=9', medium: '&min_severity=4&max_severity=8', low: '&max_severity=3' }[state.sev] ?? '';
    return api(`/incidents?limit=${PAGE}&offset=${state.page * PAGE}&hours=${state.hours}&status=${enc(state.status)}&q=${enc(state.q)}${range}`);
  },
  render: d => html`${head('Incident Analysis', 'Every attack the detection engine found, and what was done about it', tabs('list'))}
    <section class="card"><div class="card-h"><div class="controls">
      <input class="field" type="search" data-input="q" data-keep="q" value="${state.q}" placeholder="IP, host, user, technique…" aria-label="Filter incidents">
      <select data-set="sev" aria-label="Severity"><option value="">Any severity</option>${SEV.map(k => html`<option value="${k[0]}" ${state.sev === k[0] ? 'selected' : ''}>${k[1]}</option>`)}</select>
      <select data-set="status" aria-label="Status"><option value="">Any status</option><option value="active" ${state.status === 'active' ? 'selected' : ''}>Active</option>${Object.entries(STATUS).map(([k, v]) => html`<option value="${k}" ${state.status === k ? 'selected' : ''}>${v[0]}</option>`)}</select>
      ${hoursSelect()}</div><span class="muted">${d.total} found</span></div>
    ${incidentTable(d.incidents)}
    ${d.total > PAGE ? html`<div class="pager"><button class="btn" data-act="prev" ${state.page ? '' : 'disabled'}>Newer</button><span class="muted">Page ${state.page + 1} of ${Math.ceil(d.total / PAGE)}</span><button class="btn" data-act="next" ${(state.page + 1) * PAGE < d.total ? '' : 'disabled'}>Older</button></div>` : ''}</section>`,
};
const alertsView = {
  load: () => api('/alerts/live?limit=300'),
  render: d => html`${head('Live Alerts', 'Raw alerts as they leave the enricher. Only suspicious ones become incidents.', tabs('alerts'))}
    <section class="card"><div class="card-h"><h2>${d.alerts.length} latest alerts</h2>${d.stream.connected ? chip('Connected', 'run') : chip('Not connected', 'bad')}</div>${alertTable(d.alerts, d.stream.connected)}</section>`,
};

// ---------- incident detail
const isLLM = d => !/fallback/i.test(d?.reasoning_summary ?? '');
const line = (k, v) => v !== false && v !== null && v !== undefined && v !== '' && html`<dt>${k}</dt><dd>${v}</dd>`;
const caseLink = (url, n) => url && /^https?:\/\//.test(url) ? html`<a href="${url}" target="_blank" rel="noopener noreferrer">TheHive case${n ? ` #${n}` : ''}</a>` : html`<span class="muted">TheHive case not created yet</span>`;
const STEP = { detected: 'warn', planned: 'run', agent_ok: 'ok', agent_failed: 'bad', approval_requested: 'warn', approval_approved: 'ok', approval_rejected: 'bad', approval_expired: 'bad', workflow_resumed: 'run', verified: 'ok', verification_failed: 'bad', closed: 'ok' };
const timelineList = rows => rows?.length ? html`<ul class="feed">${rows.map(e => html`<li><span class="d ${STEP[e.kind] ?? ''}"></span><p><b>${words(e.kind)}</b>${e.actor ? ` by ${e.actor}` : ''}${e.text ? html`: ${words(e.text)}` : ''}${e.detail ? html` <span class="muted">(${words(e.detail).slice(0, 200)})</span>` : ''}</p>${time(e.at)}</li>`)}</ul>` : empty('No steps recorded', 'Steps appear here as they happen.');

// The parameters shown here are the exact stored ones; action_hash ties the decision to them.
function actionList(params) {
  return (params?.actions ?? []).map(a => { const q = a.parameters, t = q.target;
    return html`<div style="margin-bottom:10px"><div class="controls"><b>${a.agent}</b>${(q.primitives ?? []).map(x => html`<span class="chip warn">${words(x)}</span>`)}</div><dl>
      ${line('Block IP', (q.primitives ?? []).some(x => x.startsWith('block_ip')) && (q.source_ip ?? 'none'))}${line('On machine', t && `${t.name} (${t.host})`)}${line('On machines', q.targets && (q.targets.map(x => `${x.name} (${x.host})`).join(', ') || 'none set up'))}
      ${line('Account', q.primitives?.includes('disable_account') && (q.username ?? 'none'))}${line('Process', q.primitives?.includes('kill_process') && (q.process?.process_name || q.process?.pid || 'unknown'))}</dl></div>`; });
}
function findingsList(rows) {
  if (!rows?.length) return empty('No results yet', 'The agents have not reported.');
  return rows.map(r => { const o = r.output ?? {};
    const brief = r.agent_name === 'triage' ? `Severity ${o.confirmed_severity ?? '?'}, blast radius ${o.blast_radius ?? '?'}, decision: ${words(o.escalation_decision)}`
      : r.agent_name === 'investigation' ? `Verdict ${o.ioc_reputation?.overall_verdict ?? 'unknown'}, confidence ${o.ti_confidence ?? 'unknown'}, spread: ${o.lateral_movement_detected ? 'yes' : 'no'}` : r.error_message ?? words(r.action);
    return html`<details data-keep="f-${r.agent_name}-${r.executed_at}"><summary><b>${r.agent_name}</b> <span class="muted">${brief}</span> ${chip(r.success ? 'Done' : 'Failed', r.success ? 'ok' : 'bad')}</summary><pre>${JSON.stringify(o, null, 2)}</pre></details>`; });
}

function decisionCard(p, extra = '') {
  const left = Math.max(0, (date(p.expires_at) - Date.now()) / 1000), busy = state.deciding === p.approval_id;
  return html`<section class="approval"><div class="row"><div>
      <h2>${p.rule_description ?? 'Waiting for your decision'}</h2>
      <p class="muted">${extra}${sev(p.severity)} ${p.source_ip ? html`From <span class="mono">${p.source_ip}</span> · ` : ''}${p.hostname ? `Target ${p.hostname} · ` : ''}${p.mitre_technique ? `${p.mitre_technique} ${p.mitre_tactic ?? ''} · ` : ''}${left > 0 ? `${Math.ceil(left / 60)} min left to decide` : 'time is up'} · ${caseLink(p.case_url, p.case_number)}</p></div>
    <div class="btns"><button class="btn danger" data-decide="reject" data-id="${p.approval_id}" data-hash="${p.action_hash}" ${busy || !left ? 'disabled' : ''}>Reject</button><button class="btn primary" data-decide="approve" data-id="${p.approval_id}" data-hash="${p.action_hash}" ${busy || !left ? 'disabled' : ''}>${busy ? 'Saving' : 'Approve'}</button></div></div>
    <h3>Why a person must decide</h3><p>${p.reason_for_approval}</p>
    <h3>Exactly what will run if you approve</h3>${actionList(p.action_parameters)}
    <h3>AI summary</h3><p>${p.ai_analysis_summary || 'No summary recorded.'}</p>
    ${p.findings ? html`<h3>What the agents found</h3>${findingsList(p.findings)}` : ''}
    ${p.timeline ? html`<details data-keep="tl-${p.approval_id}"><summary><b>Timeline</b> <span class="muted">${p.timeline.length} steps</span></summary>${timelineList(p.timeline)}</details>` : ''}</section>`;
}
const APPROVAL = { PENDING: 'pending', APPROVED: 'approved', REJECTED: 'rejected', EXPIRED: 'timeout' };
const workflowText = a => a.status === 'PENDING' ? 'The workflow is paused.' : !a.resumed_at ? 'Decision saved. The workflow is about to resume.' : a.status === 'APPROVED' ? `The workflow resumed ${ago(a.resumed_at)} and the approved action was released.` : `The workflow resumed ${ago(a.resumed_at)}. Nothing was executed.`;

const detail = {
  load: async id => { const [d, t] = await Promise.all([api(`/incidents/${enc(id)}`), api(`/incidents/${enc(id)}/timeline`).catch(e => { if (e.status === 401) throw e; return null; })]); return { ...d, timeline: t?.timeline }; },
  render: d => {
    const i = d.incident ?? d.live_context, id = i.incident_id, live = d.live_context ?? {}, raw = i.raw_event ?? live;
    const tasks = d.tasks ?? [], dl = d.decision_log?.at(-1), ap = d.approval;
    const order = ['triage', 'investigation', 'response', 'containment', 'notification'];
    const steps = [['Detected', 'ok', when(i.detected_at ?? i.created_at)], ['Planned', dl || tasks.length ? 'ok' : 'run', dl ? (isLLM(dl) ? 'by the orchestrator' : 'by fallback rules') : '']];
    if (i.approval_required) steps.push(['Approval', { approved: 'ok', rejected: 'bad', timeout: 'bad', pending: 'warn' }[i.approval_status] ?? '', words(i.approval_status)]);
    order.forEach(a => { const t = tasks.find(x => x.agent === a); if (t) steps.push([a, taskMeta(t.state)[1], taskMeta(t.state)[0]]); });
    if (d.verification?.length) steps.push(['Verified', d.verification.some(v => v.last_check_ok === false) ? 'bad' : d.verification.every(v => v.last_check_ok) ? 'ok' : 'run', `${d.verification.length} checks`]);
    steps.push(['Closed', i.closed_at ? 'ok' : '', i.closed_at ? when(i.closed_at) : 'not yet'], ['Learned', i.learned_at ? 'ok' : '', i.learned_at ? when(i.learned_at) : 'not yet']);
    const rep = live.ioc_reputation ?? {}, results = Object.values(d.results ?? {}).filter(Boolean);
    const report = results.find(r => r.agent_name === 'notification')?.output?.analyst_report;
    const row = (k, v) => v !== null && v !== undefined && v !== '' && html`<dt>${k}</dt><dd>${v}</dd>`;
    return html`<div class="head"><div><a href="#/incidents">‹ All incidents</a><h1>${i.rule_description ?? 'Incident'}</h1><p><span class="mono">${id}</span></p></div>
      <div class="controls">${sev(i.severity)} ${statusChip(i.status)} ${approvalChip(i.approval_status)} ${i.false_positive ? chip('False alarm') : html`<button class="btn" data-fp="${id}">Mark as false alarm</button>`}
        <a class="btn primary" href="/api/incidents/${enc(id)}/report.pdf" download title="Download a PDF report of this incident">${svgIcon.download}Download PDF Report</a></div></div>
    ${ap?.status === 'PENDING' && date(ap.expires_at) > Date.now() ? decisionCard({ ...i, ...ap, case_url: d.case?.case_url, case_number: d.case?.case_number }) : ''}
    <section class="card" style="margin-bottom:18px"><div class="steps">${steps.map(([n, t, s]) => html`<div class="step ${t}"><b>${n}</b>${s}</div>`)}</div></section>
    <div class="grid">
      <section class="card c6"><div class="card-h"><h2>The attack</h2></div><dl>
        ${row('Source IP', html`<span class="mono">${i.source_ip ?? '–'}</span>`)}${row('Location', [raw.geo_city, raw.geo_country].filter(Boolean).join(', '))}
        ${row('Target host', i.hostname)}${row('Destination IP', i.destination_ip)}${row('User', i.username)}${row('Department', raw.user_department)}
        ${row('Asset importance', i.asset_criticality)}${row('MITRE technique', [i.mitre_technique, i.mitre_tactic].filter(Boolean).join(' · '))}
        ${row('Attack stages', (raw.kill_chain_stages ?? []).join(' → '))}${row('Wazuh rule', i.rule_id)}${row('Alerts grouped', raw.correlated_event_ids?.length)}
        ${row('Unusual behaviour', raw.anomaly_score === null || raw.anomaly_score === undefined ? null : `${raw.is_anomaly ? 'Yes' : 'No'} (score ${Number(raw.anomaly_score).toFixed(3)})`)}
        ${row('Time to detect', d.metrics && secs(d.metrics.mttd_seconds))}${row('Time to respond', d.metrics && secs(d.metrics.mttr_seconds))}</dl></section>
      <section class="card c6"><div class="card-h"><h2>What the agents found</h2></div>
        ${live.confirmed_severity === undefined && live.ti_confidence === undefined ? empty('No findings stored', 'Findings are kept for a limited time, or the agents have not reported yet.') : html`<dl>
        ${row('Confirmed severity', live.confirmed_severity)}${row('Blast radius', live.blast_radius)}${row('Systems affected', live.affected_systems_count)}
        ${row('Chance of false alarm', live.false_positive_probability === undefined ? null : `${Math.round(live.false_positive_probability * 100)}%`)}
        ${row('Threat intel confidence', live.ti_confidence === undefined || live.ti_confidence === null ? null : `${Math.round(live.ti_confidence * 100)}%`)}
        ${row('Verdict', rep.overall_verdict)}${row('VirusTotal', rep.virustotal && (rep.virustotal.skipped ? `Skipped: ${rep.virustotal.skipped}` : rep.virustotal.error ? 'Could not be reached' : rep.virustotal.reputation))}
        ${row('MISP', rep.misp && (rep.misp.error ? 'Could not be reached' : rep.misp.found ? `Known, threat level ${rep.misp.threat_level}` : 'Not known'))}
        ${row('Spread to other systems', live.lateral_movement_detected === undefined ? null : live.lateral_movement_detected ? 'Detected' : 'Not detected')}
        ${row('Recommended step', live.escalation_decision && words(live.escalation_decision))}</dl>`}</section>
    </div>
    <div class="grid">
      <section class="card c6"><div class="card-h"><h2>Orchestrator reasoning</h2>${dl ? chip(isLLM(dl) ? 'Orchestrator plan' : 'Fallback rules used', isLLM(dl) ? 'ok' : 'warn') : ''}</div>
        ${dl ? html`<p>${dl.reasoning_summary ?? 'No reason recorded.'}</p>` : empty('No plan recorded', 'This incident has no stored plan.')}
        ${ap && ap.status !== 'PENDING' ? html`<h3>Approval</h3><p>${approvalChip(APPROVAL[ap.status])} by ${ap.analyst_id}, ${when(ap.decided_at)}${ap.decision_reason ? html`<br>“${ap.decision_reason}”` : ''}<br>${workflowText(ap)}</p><p class="small muted">${ap.proposed_action}</p>` : ''}
        <h3>Case</h3><p>${caseLink(d.case?.case_url, d.case?.case_number)}</p></section>
      <section class="card c6"><div class="card-h"><h2>Agent tasks</h2></div>
        ${tasks.length ? [...tasks].sort((a, b) => order.indexOf(a.agent) - order.indexOf(b.agent)).map(t => { const r = d.results?.[t.task_id] ?? d.agent_actions?.find(a => a.task_id === t.task_id);
          return html`<details data-keep="t-${t.task_id}"><summary><b>${words(t.agent)}</b> <span class="muted">${words(t.action)}</span> ${taskChip(t.state)}</summary>${t.error ? html`<p class="t-bad small">${words(t.error)}</p>` : ''}<pre>${JSON.stringify(r?.output ?? 'No output recorded', null, 2)}</pre></details>`; }) : empty('No tasks yet', 'The orchestrator has not planned this incident.')}</section>
    </div>
    <section class="card" style="margin-bottom:18px"><div class="card-h"><h2>Timeline</h2></div>${timelineList(d.timeline)}</section>
    <section class="card" style="margin-bottom:18px"><div class="card-h"><h2>Was the response really applied?</h2></div>${checksTable(d.verification ?? [])}</section>
    <div class="grid">
      <section class="card c6"><div class="card-h"><h2>Analyst report</h2></div>${report ? html`<div class="prose">${report}</div>` : empty('No report stored', 'The notification agent writes it at the end.')}</section>
      <section class="card c6"><div class="card-h"><h2>Post-mortem</h2></div>${d.postmortem?.report ? html`<div class="prose">${typeof d.postmortem.report === 'string' ? d.postmortem.report : JSON.stringify(d.postmortem.report, null, 2)}</div>` : empty('Not written yet', 'The learning agent writes it after the incident closes.')}</section>
    </div>
    <div class="grid">
      <section class="card c6"><div class="card-h"><h2>Analyst notes</h2></div>${(d.notes ?? []).map(n => html`<p style="margin-bottom:10px"><b>${n.analyst}</b> ${ANALYST[n.kind] ?? words(n.kind)} <span class="muted small">${ago(n.created_at)}</span>${n.note ? html`<br>${n.note}` : ''}</p>`)}
        <textarea class="field" data-keep="note" id="note" placeholder="Write what you checked or decided" aria-label="New note"></textarea><p style="margin-top:8px"><button class="btn primary" data-note="${id}">Save note</button></p></section>
      <section class="card c6"><div class="card-h"><h2>Original alert</h2></div><details data-keep="raw"><summary>Show the full alert</summary><pre>${JSON.stringify(raw, null, 2)}</pre></details></section>
    </div>`;
  },
};

// ---------- agents
const JOB = { triage: 'Confirms how serious it is', investigation: 'Gathers evidence and threat intel', response: 'Acts on the attacked machine', containment: 'Blocks the attacker on every VM', notification: 'Writes the report and alerts people', learning: 'Learns from closed incidents' };
const agents = {
  load: async () => { const [a, r] = await Promise.all([api(`/agents/activity?hours=${state.hours}`), api('/reasoning?limit=12')]); return { a, r }; },
  render: ({ a, r }) => html`${head('Agent Activity', 'Six AI agents, what each one is doing, and how it has performed', hoursSelect())}
    <div class="grid">${a.agents.map(g => { const s = g.states, t = g.running[0]; return html`<section class="card c4 agent"><div class="agent-h">${icons[g.agent] ?? icons.check}<div style="flex:1"><b>${g.agent}</b><span class="muted small">${JOB[g.agent] ?? ''}</span></div>${g.alive ? chip(t ? 'Working' : 'Online', t ? 'run' : 'ok') : chip('Offline', 'bad')}</div>
      <div class="stat"><div><b>${s.completed ?? 0}</b>completed</div><div><b>${s.failed ?? 0}</b>failed</div><div><b>${s.pending ?? 0}</b>pending</div><div><b>${(s.held ?? 0) + (s.skipped ?? 0) + (s.cancelled ?? 0)}</b>not run</div></div>
      <p class="small muted">${t ? html`Now: ${words(t.action)} for ${incLink(t.incident_id)}` : g.last_at ? html`Last: ${words(g.last_action)}, ${ago(g.last_at)}` : 'No work in this period'}</p>${g.agent === 'learning' ? html`<a class="small" href="#/learning">See every learning step, embedding and ChromaDB update ›</a>` : ''}</section>`; })}</div>
    <div class="grid"><section class="card c7"><div class="card-h"><h2>Task history</h2></div>${a.tasks.length ? html`<div class="scroll"><table><thead><tr><th>Agent</th><th>Task</th><th>Incident</th><th>Result</th><th>Time</th></tr></thead><tbody>${a.tasks.slice(0, 40).map(t => html`<tr><td><b>${words(t.agent)}</b></td><td>${words(t.action)}${t.error ? html`<div class="small muted">${words(t.error).slice(0, 110)}</div>` : ''}</td><td>${incLink(t.incident_id)}</td><td>${taskChip(t.state)}</td><td>${time(t.at)}</td></tr>`)}</tbody></table></div>` : empty('No tasks in this period', 'Pick a longer period or wait for an incident.')}</section>
    <section class="card c5"><div class="card-h"><h2>How the orchestrator decided</h2></div>${r.decisions.length ? r.decisions.map(x => html`<details data-keep="d-${x.incident_id}-${x.created_at}"><summary>${sev(x.severity)} <span style="flex:1;min-width:140px">${x.rule_description ?? x.incident_id}</span> ${chip(isLLM(x) ? 'Orchestrator plan' : 'Fallback rules', isLLM(x) ? 'ok' : 'warn')}</summary><p style="margin-top:8px">${x.reasoning_summary ?? 'No reason recorded.'}</p><p class="small muted" style="margin-top:6px">Agents: ${(x.task_plan?.agent_sequence ?? []).join(' → ')} · ${ago(x.created_at)} · ${incLink(x.incident_id)}</p></details>`) : empty('No decisions yet', 'Each plan is explained here.')}</section></div>`,
};

// ---------- learning agent: every step it really ran, from the learning_events table
const ACTOR = { memory: 'ChromaDB', orchestrator: 'Orchestrator', learning: 'Learning agent' };
const ms = v => v === null || v === undefined ? '' : v < 1000 ? `${Math.round(v)} ms` : secs(v / 1000);
const pct = (a, b) => b ? `${Math.round(a / b * 100)}%` : '–';
function stageBox(s) {
  const ok = +s.ok || 0, bad = +s.failed || 0, skip = +s.skipped || 0, total = ok + bad + skip;
  const latestFailed = bad && s.last_at && s.last_at !== s.last_ok_at;
  const tone = !total ? 'idle' : latestFailed ? 'bad' : 'ok';
  return html`<div class="lstep ${tone}" data-tip="${s.label}|${ok} done · ${bad} failed${skip ? ` · ${skip} skipped` : ''}${s.avg_ms !== null && s.avg_ms !== undefined ? `|average ${ms(+s.avg_ms)}` : ''}">
    <b>${s.label}</b><div class="n num">${total ? ok : '–'}</div>
    <small>${total ? html`${bad ? html`<span class="t-bad">${bad} failed</span> · ` : ''}${s.last_at ? ago(s.last_at) : ''}` : 'not run yet'}</small>
    <div class="bar-s">${total ? html`<i style="width:${ok / total * 100}%;background:var(--accent)"></i><i style="width:${skip / total * 100}%;background:var(--faint)"></i><i style="width:${bad / total * 100}%;background:var(--red)"></i>` : ''}</div></div>`;
}
function learningFeed(events, labels) {
  if (!events.length) return empty('No learning activity yet', 'Each step appears here the moment the learning agent or ChromaDB runs it.');
  return html`<ul class="feed" style="max-height:560px">${events.map(e => html`<li><span class="d ${{ ok: 'ok', failed: 'bad', skipped: 'warn' }[e.status] ?? ''}"></span>
    <p><b>${labels[e.stage] ?? words(e.stage)}</b><span class="tag">${ACTOR[e.actor] ?? e.actor}</span>${e.status === 'failed' ? html` <span class="t-bad">failed</span>` : ''}
      <br><span class="muted">${e.detail ?? ''}${e.duration_ms !== null ? ` · ${ms(e.duration_ms)}` : ''}</span>
      ${e.stage === 'retrieval' && e.data?.matches?.length ? html`<br><span class="small muted">Matched: ${e.data.matches.join(', ')}${e.data.top_similarity !== null && e.data.top_similarity !== undefined ? ` (best similarity ${Math.round(e.data.top_similarity * 100)}%)` : ''}</span>` : ''}
      ${e.incident_id ? html` <a class="small" href="#/incident/${enc(e.incident_id)}">${e.incident_id}</a>` : ''}</p>${time(e.created_at)}</li>`)}</ul>`;
}
const learning = {
  load: () => api(`/learning?hours=${state.hours}`),
  render: d => {
    const t = d.totals, m = d.memory ?? {}, labels = Object.fromEntries([...d.pipeline, ...d.knowledge].map(s => [s.stage, s.label]));
    const seeded = m.available && m.learned_incidents_count !== null && m.learned_incidents_count !== undefined ? m.incidents_count - m.learned_incidents_count : null;
    const lastStore = d.pipeline.find(s => s.stage === 'embedding_indexed');
    return html`${head('Learning Agent', 'How PROTEGO turns closed incidents into knowledge it reuses for the next attack', hoursSelect())}
    ${d.tracking_since ? '' : html`<section class="card" style="margin-bottom:18px"><p class="muted">No learning step has been recorded yet. Steps are tracked from this version on; the counts below that come from incidents and ChromaDB are complete.</p></section>`}
    <div class="grid">
      ${kpi({ label: 'Incidents Learned', value: t.processed, sub: `in this period · ${t.processed_ever} in total · ${t.waiting} waiting`, icon: icons.learning, href: '#/learning', lead: true })}
      ${kpi({ label: 'Embeddings Generated', value: t.embeddings_generated, sub: t.embedding_dimensions ? `${t.embedding_dimensions}-dimension vectors · ${t.embedding_model}` : `model ${t.embedding_model ?? 'not reported'}`, icon: icons.vector, href: '#/learning' })}
      ${kpi({ label: 'Stored in ChromaDB', value: m.available ? m.incidents_count + (m.false_positives_count ?? 0) : '–', sub: m.available ? `knowledge-base records · ${t.embeddings_indexed} indexed in this period` : `ChromaDB unavailable: ${m.error ?? 'no answer'}`, icon: icons.database, href: '#/learning', tone: m.available ? '' : 't-bad' })}
      ${kpi({ label: 'Knowledge Retrievals', value: t.retrievals, sub: t.retrievals ? `${t.retrievals_with_matches} found similar past incidents (${pct(t.retrievals_with_matches, t.retrievals)})` : 'none in this period', icon: icons.search, href: '#/learning' })}
    </div>
    <section class="card" style="margin-bottom:18px"><div class="card-h"><h2>Learning pipeline</h2><span class="small muted">Steps run for each closed incident, in order · counts in this period</span></div>
      <div class="lpipe">${d.pipeline.map(stageBox)}</div>
      <h3>Knowledge use and upkeep</h3><div class="lpipe">${d.knowledge.map(stageBox)}</div></section>
    <div class="grid">
      <section class="card c8"><div class="card-h"><h2>Activity timeline</h2><span class="small muted">${d.events.length} latest steps${d.tracking_since ? ` · tracked since ${when(d.tracking_since)}` : ''}</span></div>${learningFeed(d.events, labels)}</section>
      <div class="c4" style="display:grid;gap:18px;align-content:start">
        <section class="card"><div class="card-h"><h2>Knowledge base</h2>${m.available ? chip('ChromaDB online', 'ok') : chip('Unavailable', 'bad')}</div>
          ${m.available ? html`<div class="kv">
            <span>Incident memories</span><b class="num">${m.incidents_count}</b>
            ${seeded !== null ? html`<span>· from real incidents</span><b class="num">${m.learned_incidents_count}</b><span>· seed examples</span><b class="num">${seeded}</b>` : ''}
            <span>False-alarm patterns</span><b class="num">${m.false_positives_count}</b>
            <span>Embedding model</span><b>${m.embedding_model ?? t.embedding_model ?? '–'}</b>
            <span>Vector size</span><b>${t.embedding_dimensions ? `${t.embedding_dimensions} dimensions` : 'not recorded yet'}</b>
            <span>Last stored</span><b>${lastStore?.last_ok_at ? ago(lastStore.last_ok_at) : '–'}</b>
            <span>Average indexing time</span><b>${lastStore?.avg_ms !== null && lastStore?.avg_ms !== undefined ? ms(+lastStore.avg_ms) : '–'}</b></div>` : html`<p class="t-bad small">${m.error ?? 'The orchestrator did not answer.'}</p><p class="small muted" style="margin-top:6px">Closed incidents stay unlearned and are retried until ChromaDB is back.</p>`}</section>
        <section class="card"><div class="card-h"><h2>How the knowledge is used</h2></div>
          <div class="meter"><span>Retrievals with a match</span><div class="track"><div class="fill" style="width:${t.retrievals ? t.retrievals_with_matches / t.retrievals * 100 : 0}%"></div></div><b class="num">${pct(t.retrievals_with_matches, t.retrievals)}</b></div>
          <div class="kv" style="margin-top:12px"><span>Average best similarity</span><b>${t.avg_top_similarity !== null && t.avg_top_similarity !== undefined ? `${Math.round(t.avg_top_similarity * 100)}%` : '–'}</b>
            <span>Known false-alarm matches</span><b class="num">${t.fp_matches ?? 0}</b><span>Post-mortems written</span><b class="num">${t.postmortems}</b><span>Rule suggestions</span><b class="num">${t.recommendations}</b>
            <span>Failed steps</span><b class="num ${t.failures ? 't-bad' : ''}">${t.failures}</b></div></section>
      </div>
    </div>
    <div class="grid">
      <section class="card c6"><div class="card-h"><h2>Daily activity</h2><div class="legend"><span><i style="background:var(--accent)"></i>Stored</span><span><i style="background:#6f8a85"></i>Retrieved</span><span><i style="background:var(--red)"></i>Failed</span></div></div>
        ${columns(d.days, [['stored', 'Stored in ChromaDB', 'var(--accent)'], ['retrieved', 'Retrievals', '#6f8a85'], ['failed', 'Failed steps', 'var(--red)']])}</section>
      <section class="card c6"><div class="card-h"><h2>Errors and waiting incidents</h2></div>
        ${d.failures.length ? html`<ul class="feed" style="max-height:220px">${d.failures.map(f => html`<li><span class="d bad"></span><p><b>${labels[f.stage] ?? words(f.stage)}</b><span class="tag">${ACTOR[f.actor] ?? f.actor}</span><br><span class="muted">${f.detail ?? 'No reason recorded'}</span>${f.incident_id ? html` <a class="small" href="#/incident/${enc(f.incident_id)}">${f.incident_id}</a>` : ''}</p>${time(f.created_at)}</li>`)}</ul>` : empty('No failed steps', 'Nothing has failed in this period.')}
        <h3>Waiting to be learned (${d.waiting.length})</h3>
        ${d.waiting.length ? html`<table><tbody>${d.waiting.map(w => html`<tr><td>${sev(w.severity)}</td><td class="grow">${w.rule_description ?? 'Unnamed rule'}<div class="small">${incLink(w.incident_id)}</div></td><td>${w.closed_at ? html`closed ${time(w.closed_at)}` : ''}</td></tr>`)}</tbody></table>` : html`<p class="small muted">Every closed incident has been learned.</p>`}</section>
    </div>`;
  },
};

// ---------- verification
function checkState(c) { return c.escalated ? ['Escalated to analyst', 'bad'] : c.last_check_ok === false ? ['Not in place', 'bad'] : c.last_check_ok ? (c.reapply_count ? ['Re-applied, now in place', 'ok'] : ['In place', 'ok']) : ['Waiting for first check', 'warn']; }
function checksTable(rows) {
  if (!rows.length) return empty('No changes to verify', 'When response or containment changes a machine, the change is re-checked right away, after 5 and after 15 minutes.');
  return html`<div class="scroll"><table><thead><tr><th>Change</th><th>Target</th><th>Checks</th><th>State</th><th>Fixes</th><th>Last check</th><th>Incident</th></tr></thead><tbody>${rows.map(c => html`<tr><td><b>${words(c.check_type)}</b></td><td class="mono">${c.target}</td><td><div class="ticks">${['T+0', 'T+5', 'T+15'].map((t, n) => html`<i class="${n + 1 < c.check_count ? 'done' : n + 1 === c.check_count ? (c.last_check_ok ? 'ok' : 'bad') : ''}" title="${n < c.check_count ? 'checked' : 'not checked yet'}">${t}${n < c.check_count ? ' ✓' : ''}</i>`)}</div></td><td>${chip(...checkState(c))}${c.last_check_reason && !c.last_check_ok ? html`<div class="small muted">${c.last_check_reason}</div>` : ''}</td><td>${c.reapply_count ?? 0}</td><td>${time(c.verified_at)}</td><td>${incLink(c.incident_id)}</td></tr>`)}</tbody></table></div>`;
}
const verification = {
  load: () => api('/verification'),
  render: d => { const n = f => d.checks.filter(f).length; return html`${head('Response Verification', 'Proof that each response action really took effect, and stayed in effect')}
    <div class="grid">${kpi({ label: 'In Place', value: n(c => c.last_check_ok === true), sub: `of ${d.checks.length} changes`, icon: icons.check, href: '#/verification', lead: true })}
      ${kpi({ label: 'Waiting', value: n(c => c.last_check_ok === null), sub: 'for the first check', icon: icons.timer, href: '#/verification' })}
      ${kpi({ label: 'Re-applied', value: n(c => c.reapply_count > 0), sub: 'undone, then fixed automatically', icon: icons.heart, href: '#/verification' })}
      ${kpi({ label: 'Escalated', value: n(c => c.escalated), sub: 'need a person', icon: icons.alert, href: '#/verification', tone: n(c => c.escalated) ? 't-bad' : '' })}</div>
    <section class="card" style="margin-bottom:18px"><div class="card-h"><h2>Verified changes</h2></div>${checksTable(d.checks)}</section>
    <section class="card"><div class="card-h"><h2>Response and containment actions</h2></div>${d.actions.length ? html`<div class="scroll"><table><thead><tr><th>Agent</th><th>Action</th><th>Attack</th><th>Incident</th><th>Result</th><th>Time</th></tr></thead><tbody>${d.actions.map(t => html`<tr><td><b>${t.agent}</b></td><td>${words(t.action)}${t.error ? html`<div class="small muted">${words(t.error).slice(0, 140)}</div>` : ''}</td><td class="grow">${t.rule_description ?? '–'}</td><td>${incLink(t.incident_id)}</td><td>${taskChip(t.state)}</td><td>${time(t.at)}</td></tr>`)}</tbody></table></div>` : empty('No actions yet', 'Nothing has been changed on any machine.')}</section>`; },
};

// ---------- system
const DEP = { ok: ['Connected', 'ok'], configured: ['Set up', 'ok'], degraded: ['Limited', 'warn'], down: ['Not reachable', 'bad'], not_configured: ['Not set up', ''] };
const system = {
  load: async () => { const [s, h, f] = await Promise.all([api('/system'), api('/healing/events?limit=30'), api('/failed_events?limit=10')]); return { s, h, f }; },
  render: ({ s, h, f }) => { const x = health(s), o = s.orchestrator, hb = s.pipeline?.heartbeat;
    const svc = [['Orchestrator', o?.status === 'running', o?.status === 'running' ? `${s.active_plans} plans running` : o?.error ?? 'down'], ['Kafka', o?.kafka?.connected, o?.kafka?.connected ? 'messages flowing' : o?.kafka?.last_error ?? 'not connected'], ['Redis', o?.redis === 'connected', o?.redis ?? 'unknown'], ['PostgreSQL', s.postgres?.state === 'ok', s.postgres?.detail],
      ['AI memory (ChromaDB)', s.memory?.available, s.memory?.available ? `${s.memory.incidents_count} incidents, ${s.memory.false_positives_count} false alarms` : s.memory?.error ?? 'not ready'], ['Watchdog', s.watchdog_alive, s.watchdog_alive ? 'watching every container' : 'no heartbeat'], ['Pipeline test message', hb?.ok, hb ? `${secs(hb.latency_seconds)} round trip` : 'no reading']];
    return html`${head('System Health', 'Every part of PROTEGO, its connections, and how it repairs itself', html`<span class="chip ${{ 't-ok': 'ok', 't-warn': 'warn', 't-bad': 'bad', 't-blue': 'run' }[x.tone]}">${x.word}</span>`)}
    <section class="card" style="margin-bottom:18px"><div class="card-h"><h2>Pipeline</h2></div>${pipelineFlow(s)}</section>
    <div class="grid"><section class="card c5"><div class="card-h"><h2>Core services</h2></div><table><tbody>${svc.map(([n, ok, t]) => html`<tr><td><b>${n}</b><div class="small muted">${t}</div></td><td style="text-align:right">${ok ? chip('Working', 'ok') : chip('Problem', 'bad')}</td></tr>`)}${(s.agents ?? []).map(a => html`<tr><td><b>${a.agent} agent</b></td><td style="text-align:right">${a.alive ? chip('Working', 'ok') : chip('Offline', 'bad')}</td></tr>`)}</tbody></table></section>
    <section class="card c7"><div class="card-h"><h2>Outside connections</h2><span class="small muted">${s.dependencies?.checked_at ? `checked ${ago(s.dependencies.checked_at)}` : 'checking…'}</span></div><table><tbody>${(s.dependencies?.items ?? []).map(d => html`<tr><td><b>${d.name}</b><div class="small muted">${d.role}</div></td><td class="small muted">${d.detail}${d.ms !== undefined ? ` (${d.ms} ms)` : ''}</td><td style="text-align:right">${chip(...DEP[d.state])}</td></tr>`)}</tbody></table></section></div>
    <div class="grid"><section class="card c7"><div class="card-h"><h2>Self-healing log</h2></div>${h.events.length ? html`<div class="scroll"><table><thead><tr><th>Part</th><th>What happened</th><th>Recovered in</th><th>Time</th></tr></thead><tbody>${h.events.map(e => html`<tr><td><b>${e.agent_name}</b></td><td>${words(e.event_type)}${e.log_summary ? html`<div class="small muted">${e.log_summary.slice(0, 120)}</div>` : ''}</td><td>${secs(e.recovery_time_seconds)}</td><td>${time(e.recovered_at)}</td></tr>`)}</tbody></table></div>` : empty('Nothing needed repair', 'Restarts and fixes are listed here.')}</section>
    <section class="card c5"><div class="card-h"><h2>Messages that could not be processed</h2></div>${f.events.length ? html`<table><tbody>${f.events.map(e => html`<tr><td>${e.kafka_topic}</td><td>${time(e.received_at)}</td></tr>`)}</tbody></table>` : empty('None', 'Every message was handled.')}</section></div>`; },
};

// ---------- analyst
const analyst = {
  load: () => api('/analyst/queue'),
  render: d => html`${head('Analyst Console', 'Decide on risky actions, review what the AI did, and teach it', html`<span class="muted">Acting as</span> <b>${state.user}</b>${state.login ? '' : html` <button class="link" data-act="rename">change name</button>`}`)}
    <div class="card-h"><h2>Waiting for your decision (${d.pending.length})</h2></div>
    ${state.result ? html`<section class="card" style="margin-bottom:18px"><p>${chip(state.result.status === 'APPROVED' ? 'Approved' : 'Rejected', state.result.status === 'APPROVED' ? 'ok' : 'bad')} ${incLink(state.result.incident_id)} by ${state.result.analyst_id}. ${workflowText(state.result)}</p></section>` : ''}
    ${d.problem ? html`<section class="card" style="margin-bottom:18px"><p class="t-bad">Approvals cannot be shown: ${d.problem}</p></section>` : ''}
    ${d.pending.length ? d.pending.map(p => decisionCard(p, html`${incLink(p.incident_id)} · `)) : html`<section class="card" style="margin-bottom:18px">${empty('Nothing to decide', 'When Triage asks for a person, the incident stops here before any machine is changed.')}</section>`}
    <section class="card" style="margin-bottom:18px"><div class="card-h"><h2>Needs review (${d.review.length})</h2><span class="small muted">Serious or timed out, and no analyst has looked yet</span></div>
      ${d.review.length ? html`<div class="scroll"><table><thead><tr><th>Severity</th><th>Incident</th><th>Source</th><th>Target</th><th>Status</th><th>Found</th><th></th></tr></thead><tbody>${d.review.map(i => html`<tr><td>${sev(i.severity)}</td><td class="grow">${i.rule_description ?? 'Unnamed rule'}<div class="small">${incLink(i.incident_id)}</div></td><td class="mono">${i.source_ip ?? '–'}</td><td>${i.hostname ?? '–'}</td><td>${statusChip(i.status)} ${approvalChip(i.approval_status)}</td><td>${time(i.created_at)}</td><td><div class="controls" style="flex-wrap:nowrap"><button class="btn" data-review="${i.incident_id}">Add note</button><button class="btn" data-fp="${i.incident_id}">False alarm</button></div></td></tr>`)}</tbody></table></div>` : empty('All reviewed', 'Nice work.')}</section>
    <div class="grid"><section class="card c6"><div class="card-h"><h2>Analyst history</h2></div>${feed(d.history.map(n => ({ kind: 'analyst', at: n.created_at, incident_id: n.incident_id, actor: n.analyst, text: n.note, extra: n.kind })), 'Your decisions and notes are recorded here.')}</section>
    <section class="card c6"><div class="card-h"><h2>Suggestions from the learning agent</h2></div>${d.recommendations.length ? html`<ul class="feed">${d.recommendations.map(r => html`<li><span class="d run"></span><p><b>${r.rule_id}</b> ${r.recommendation}</p>${time(r.created_at)}</li>`)}</ul>` : empty('No suggestions yet', 'They appear after incidents are learned.')}
      ${d.false_positive_patterns.length ? html`<h3>Repeated false alarms</h3><table><tbody>${d.false_positive_patterns.map(p => html`<tr><td class="mono">${p.source_ip ?? '–'}</td><td>Rule ${p.rule_id ?? '–'}</td><td>${p.mitre_technique ?? ''}</td><td>${p.fp_count} times</td></tr>`)}</tbody></table>` : ''}</section></div>`,
};

// ------------------------------------------------------------ router + refresh
const NAV = [['#/', 'Dashboard', icons.dashboard], ['#/incidents', 'Incident Analysis', icons.incidents], ['#/agents', 'Agent Activity', icons.agents], ['#/learning', 'Learning Agent', icons.learning], ['#/verification', 'Response Verification', icons.verification], ['#/system', 'System Health', icons.system], ['#/analyst', 'Analyst Console', icons.analyst]];
let view, arg, routeId = 0, last = '', timer, pending = 0;

function route() {
  const [, a = '', b = ''] = location.hash.split('/');
  [view, arg] = a === 'incidents' ? [b === 'alerts' ? alertsView : incidents] : a === 'incident' ? [detail, decodeURIComponent(b)] : [{ agents, learning, verification, system, analyst }[a] ?? dashboard];
  routeId++; last = ''; state.filterOpen = false; $('#tip').hidden = true; document.body.classList.remove('nav-open');
  main.innerHTML = '<div class="skeleton">Loading…</div>'; window.scrollTo(0, 0);
  drawNav(); refresh();
}
function drawNav() {
  const cur = view === detail || view === alertsView ? '#/incidents' : '#/' + (location.hash.split('/')[1] ?? '');
  $('#nav').innerHTML = html`${NAV.map(([h, t, i]) => html`<a href="${h}" title="${t}" ${cur === h ? 'aria-current=page' : ''}>${i}<span class="label">${t}</span>${h === '#/analyst' && pending ? html`<span class="count" title="Waiting for a decision">${pending}</span>` : ''}</a>`)}`;
  $('#crumb').textContent = view === detail ? `Incident ${arg}` : view === alertsView ? 'Live Alerts' : (NAV.find(n => n[0] === cur) ?? NAV[0])[1];
}
function paint(out) {
  out = String(out);
  if (out === last) return;
  last = out;
  const keep = {}, act = document.activeElement, focus = act?.dataset?.keep, sel = focus && act.selectionStart;
  main.querySelectorAll('[data-keep]').forEach(e => { keep[e.dataset.keep] = e.tagName === 'DETAILS' ? e.open : e.value; });
  const scrolls = [...main.querySelectorAll('.feed,.scroll')].map(e => [e.scrollTop, e.scrollLeft]);
  main.innerHTML = out;
  main.querySelectorAll('[data-keep]').forEach(e => { const v = keep[e.dataset.keep]; if (v === undefined) return; if (e.tagName === 'DETAILS') e.open = v; else e.value = v; if (e.dataset.keep === focus) { e.focus(); try { e.setSelectionRange(sel, sel); } catch { /* not a text field */ } } });
  main.querySelectorAll('.feed,.scroll').forEach((e, n) => { if (scrolls[n]) [e.scrollTop, e.scrollLeft] = scrolls[n]; });
}
let lastData;
async function refresh() {
  clearTimeout(timer);
  const mine = routeId, v = view;
  const token = refresh.token = {};
  try {
    const data = await v.load(arg);
    if (mine !== routeId || token !== refresh.token) return;
    lastData = data; paint(v.render(data));
    $('#offline').hidden = true;
    const n = data.o?.pending_approvals ?? data.s?.pending_approvals ?? data.pending?.length ?? (await api('/approvals').then(r => r.approvals.length, () => pending));
    if (n !== pending) { pending = n; drawNav(); }
  } catch (e) {
    if (mine !== routeId || token !== refresh.token) return;
    if (e.status === 401) return showLogin();
    const msg = e.status === 404 ? 'This incident does not exist.' : `Cannot load live data (${e.message}). Trying again…`;
    if (!last) main.innerHTML = html`<div class="skeleton">${msg}</div>`;
    else { $('#offline').textContent = `${msg} What you see may be out of date.`; $('#offline').hidden = false; }
    if (!(e instanceof TypeError) && !e.status) console.error(e);
  }
  timer = setTimeout(() => document.hidden ? refresh.later = true : refresh(), 5000);
}
document.addEventListener('visibilitychange', () => { if (!document.hidden && refresh.later) { refresh.later = false; refresh(); } });

// ------------------------------------------------------------ actions
let toastTimer;
function toast(msg, bad) { const t = $('#toast'); t.textContent = msg; t.className = 'toast' + (bad ? ' bad' : ''); t.hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 4500); }
function ask({ title, text, label, button, tone = 'primary', required, value = '', check }) {
  return new Promise(done => {
    const d = $('#dialog');
    d.innerHTML = html`<form method="dialog"><h2>${title}</h2><p class="muted">${text}</p><label>${label}<textarea class="field" name="v" ${required ? 'required' : ''}>${value}</textarea></label>${check ? html`<label><input type="checkbox" name="c"> ${check}</label>` : ''}<div class="btns"><button class="btn" value="no" formnovalidate>Cancel</button><button class="btn ${tone}" value="yes">${button}</button></div></form>`;
    d.returnValue = 'no';
    d.onclose = () => { ask.checked = !!d.querySelector('[name=c]')?.checked; done(d.returnValue === 'yes' ? d.querySelector('textarea').value.trim() : null); };
    d.showModal();
  });
}
async function send(path, body, ok) {
  try { await api(path, { analyst: state.user, ...body }); toast(ok); refresh(); return true; }
  catch (e) { if (e.status === 401) showLogin(); else toast(e.message, true); return false; }
}
document.addEventListener('click', async ev => {
  const t = ev.target.closest('[data-act],[data-decide],[data-fp],[data-note],[data-review],a,[data-go]');
  if (state.filterOpen && !ev.target.closest('.pop,[data-act=filter]')) { state.filterOpen = false; paint(view.render(lastData)); }
  if (!t || t.tagName === 'A') return;
  const d = t.dataset;
  if (d.go) location.hash = d.go;
  else if (d.act === 'filter') { state.filterOpen = !state.filterOpen; paint(view.render(lastData)); }
  else if (d.act === 'prev' || d.act === 'next') { state.page += d.act === 'next' ? 1 : -1; refresh(); }
  else if (d.act === 'rename') { const n = await ask({ title: 'Your name', text: 'Saved with every decision you make.', label: 'Name', button: 'Save', required: true, value: state.user }); if (n) { setUser(n.slice(0, 80)); try { localStorage.protegoName = state.user; } catch { /* private mode */ } refresh(); } }
  else if (d.decide) {
    const yes = d.decide === 'approve';
    const c = await ask({ title: yes ? 'Approve these actions?' : 'Reject these actions?', text: yes ? 'The agents will change real machines right away, exactly as listed.' : 'The held actions will never run for this incident. The report is still written.', label: yes ? 'Reason (optional)' : 'Reason (required)', button: yes ? 'Approve' : 'Reject', tone: yes ? 'primary' : 'danger', required: !yes, check: !yes && 'Also call for a person to take over (Slack)' });
    if (c !== null && !state.deciding) {
      state.deciding = d.id; paint(view.render(lastData));
      try {
        state.result = await api(`/approvals/${enc(d.id)}/${d.decide}`, yes ? { action_hash: d.hash, reason: c } : { action_hash: d.hash, reason: c, escalate: ask.checked });
        toast(yes ? (state.result.workflow === 'resumed' ? 'Approved. The workflow has resumed.' : 'Approved. The workflow resumes in a moment.') : 'Rejected. Nothing will be changed.');
      } catch (e) { if (e.status === 401) showLogin(); else toast(e.message, true); }
      state.deciding = null; refresh();
    }
  } else if (d.fp) {
    const c = await ask({ title: 'Mark as a false alarm?', text: 'The AI remembers this pattern and trusts similar alerts less.', label: 'Why is it a false alarm?', button: 'Mark false alarm', required: true });
    if (c) send(`/incidents/${enc(d.fp)}/false_positive`, { reason: c }, 'Marked as a false alarm.');
  } else if (d.review) {
    const c = await ask({ title: 'Add a note', text: 'This also marks the incident as reviewed.', label: 'Note', button: 'Save note', required: true });
    if (c) send(`/incidents/${enc(d.review)}/notes`, { note: c }, 'Note saved.');
  } else if (d.note) {
    const box = $('#note'); if (!box.value.trim()) return toast('Write something first.', true);
    if (await send(`/incidents/${enc(d.note)}/notes`, { note: box.value }, 'Note saved.')) { const b = $('#note'); if (b) b.value = ''; }
  }
});
document.addEventListener('change', ev => {
  const d = ev.target.dataset;
  if (d.set) { state[d.set] = d.set === 'hours' ? +ev.target.value : ev.target.value; state.page = 0; refresh(); }
  if (d.sev) { ev.target.checked ? state.shown.add(d.sev) : state.shown.delete(d.sev); paint(view.render(lastData)); }
});
let typing;
document.addEventListener('input', ev => { if (ev.target.dataset.input === 'q') { state.q = ev.target.value; state.page = 0; clearTimeout(typing); typing = setTimeout(refresh, 300); } });
$('#search').addEventListener('submit', ev => { ev.preventDefault(); Object.assign(state, { q: ev.target.q.value, page: 0, hours: 0, status: '', sev: '' }); ev.target.reset(); if (location.hash === '#/incidents') route(); else location.hash = '#/incidents'; });
document.addEventListener('mousemove', ev => {
  const el = ev.target.closest?.('[data-tip]'), tip = $('#tip');
  if (!el) { tip.hidden = true; return; }
  tip.innerHTML = html`${el.dataset.tip.split('|').map((l, n) => n ? html`<div>${l}</div>` : html`<b>${l}</b>`)}`;
  tip.hidden = false;
  tip.style.left = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8) + 'px';
  tip.style.top = Math.max(8, ev.clientY - tip.offsetHeight - 12) + 'px';
});

// ------------------------------------------------------------ sign in
function setUser(u) { state.user = u; $('#who').textContent = u; $('#avatar').textContent = (u || '?').trim().charAt(0); }
function showLogin() {
  clearTimeout(timer); routeId++; last = ''; $('#top').hidden = true; $('#offline').hidden = true; document.body.classList.add('signed-out');
  main.innerHTML = html`<div class="login"><img src="/static/logo.svg" alt=""><h1>PROTEGO</h1><p class="muted">Sign in to the security dashboard</p><form class="card" id="login"><label>User name<input class="field" name="u" autocomplete="username" required></label><label>Password<input class="field" name="p" type="password" autocomplete="current-password" required></label><p class="t-bad" id="login-err" role="alert"></p><button class="btn primary" style="justify-content:center">Sign in</button></form></div>`;
  $('#login').onsubmit = async ev => { ev.preventDefault(); const f = ev.target; try { await api('/login', { username: f.u.value, password: f.p.value }); start(); } catch (e) { $('#login-err').textContent = e.message; } };
}
$('#logout').onclick = async () => { await api('/logout', {}); showLogin(); };
$('#menu').onclick = () => document.body.classList.toggle('nav-open');
$('#scrim').onclick = () => document.body.classList.remove('nav-open');
async function start() {
  try {
    const s = await api('/session');
    state.login = s.login_required;
    if (!s.user) return showLogin();
    let name = s.user; if (!s.login_required) { try { name = localStorage.protegoName || name; } catch { /* private mode */ } }
    setUser(name); $('#logout').hidden = !s.login_required; $('#top').hidden = false; document.body.classList.remove('signed-out');
    route();
  } catch { main.innerHTML = '<div class="skeleton">Cannot reach the PROTEGO server. Trying again…</div>'; setTimeout(start, 4000); }
}
window.addEventListener('hashchange', () => { if (!$('#top').hidden) route(); });
start();
