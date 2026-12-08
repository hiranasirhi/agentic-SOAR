"""Incident PDF report. Built only from what PROTEGO stored for the incident
(PostgreSQL, Redis, the orchestrator's timeline): a missing value is left out
or shown as "Not recorded", never guessed."""

import html
import io
import json
import re
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (BaseDocTemplate, Frame, KeepTogether, PageTemplate, Paragraph,
                                Preformatted, Spacer, Table, TableStyle)

INK = colors.HexColor("#10201f")
MUTED = colors.HexColor("#5b6f6c")
TEAL = colors.HexColor("#14a38b")
DARK = colors.HexColor("#0b1716")
LINE = colors.HexColor("#d5e2df")
SOFT = colors.HexColor("#eef5f3")
SEV_COLOR = {"critical": colors.HexColor("#d63a4f"), "high": colors.HexColor("#e07b16"),
             "medium": colors.HexColor("#c79100"), "low": TEAL}

S = {
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=INK, spaceAfter=2),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=DARK,
                         spaceBefore=12, spaceAfter=6, keepWithNext=1),
    "h3": ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=9.5, leading=12, textColor=DARK,
                         spaceBefore=6, spaceAfter=3, keepWithNext=1),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9, leading=12.5, textColor=INK, alignment=TA_LEFT),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=7.8, leading=10, textColor=MUTED),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.2, leading=10.5, textColor=INK),
    "key": ParagraphStyle("key", fontName="Helvetica-Bold", fontSize=8.2, leading=10.5, textColor=MUTED),
    "th": ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=colors.white),
    "mono": ParagraphStyle("mono", fontName="Courier", fontSize=7.4, leading=9.2, textColor=INK),
    "bullet": ParagraphStyle("bullet", fontName="Helvetica", fontSize=9, leading=12.5, textColor=INK,
                             leftIndent=12, bulletIndent=2),
}
NOT_RECORDED = "Not recorded"


# ------------------------------------------------------------------ helpers
def esc(v) -> str:
    return html.escape(str(v), quote=False)


def present(v) -> bool:
    return v is not None and v != "" and v != [] and v != {}


def ts(v) -> str:
    if not v:
        return ""
    if isinstance(v, str):
        try:
            v = datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return v
    if v.tzinfo is None:
        v = v.replace(tzinfo=timezone.utc)
    return v.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M:%S UTC")


def secs(v) -> str:
    if v is None:
        return ""
    v = float(v)
    if v < 60:
        return f"{v:.1f} s"
    if v < 3600:
        return f"{int(v // 60)} min {int(v % 60)} s"
    return f"{v / 3600:.1f} h"


def words(v) -> str:
    return str(v).replace("_", " ") if v is not None else ""


def band(sev) -> str:
    sev = sev or 0
    return "critical" if sev >= 9 else "high" if sev >= 7 else "medium" if sev >= 4 else "low"


def para(text, style="body"):
    return Paragraph(esc(text), S[style])


def kv_table(rows, widths=(48 * mm, None)):
    """rows of (label, value); empty values are left out."""
    rows = [(k, v) for k, v in rows if present(v)]
    if not rows:
        return None
    data = [[Paragraph(esc(k), S["key"]), v if hasattr(v, "wrap") else Paragraph(esc(v), S["cell"])]
            for k, v in rows]
    t = Table(data, colWidths=[widths[0], (174 * mm - widths[0])])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


def grid(header, rows, widths):
    if not rows:
        return None
    data = [[Paragraph(esc(h), S["th"]) for h in header]]
    data += [[c if hasattr(c, "wrap") else Paragraph(esc(c if c not in (None, "") else "–"), S["cell"])
              for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), DARK),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, SOFT]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 1), (-1, -1), 0.3, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


def markdown(text):
    """Small Markdown subset used by the LLM reports: headings, bullets, bold."""
    out = []
    for raw in str(text).splitlines():
        line = raw.rstrip()
        if not line.strip() or set(line.strip()) <= set("-*_="):
            continue
        inline = esc(line.strip())
        inline = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", inline)
        inline = re.sub(r"`(.+?)`", r'<font face="Courier">\1</font>', inline)
        m = re.match(r"^(#{1,6})\s+(.*)", inline)
        if m:
            out.append(Paragraph(m.group(2), S["h3"]))
        elif re.match(r"^([-*•]|\d+\.)\s+", inline):
            out.append(Paragraph(re.sub(r"^([-*•]|\d+\.)\s+", "", inline), S["bullet"], bulletText="•"))
        else:
            out.append(Paragraph(inline, S["body"]))
    return out


def mono_block(value, limit=4000):
    text = value if isinstance(value, str) else json.dumps(value, indent=2, default=str)
    if len(text) > limit:
        text = text[:limit] + "\n… (truncated)"
    return Preformatted(text, S["mono"], maxLineLength=110)


# ------------------------------------------------------------------ page frame
class Doc(BaseDocTemplate):
    def __init__(self, buf, meta):
        super().__init__(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                         topMargin=30 * mm, bottomMargin=18 * mm,
                         title=f"PROTEGO incident report {meta['id']}", author="PROTEGO SOAR",
                         subject=meta.get("title") or "Incident report")
        self.meta = meta
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="f")
        self.addPageTemplates([PageTemplate(id="p", frames=[frame], onPage=self.decorate)])

    def decorate(self, c, doc):
        w, h = A4
        c.saveState()
        c.setFillColor(DARK)
        c.rect(0, h - 22 * mm, w, 22 * mm, stroke=0, fill=1)
        c.setFillColor(TEAL)
        c.rect(0, h - 22.8 * mm, w, 0.8 * mm, stroke=0, fill=1)
        # shield mark
        x, y = 18 * mm, h - 17.5 * mm
        p = c.beginPath()
        p.moveTo(x + 5 * mm, y + 13 * mm)
        p.lineTo(x + 10 * mm, y + 11 * mm)
        p.lineTo(x + 10 * mm, y + 6.5 * mm)
        p.curveTo(x + 10 * mm, y + 3 * mm, x + 8 * mm, y + 1 * mm, x + 5 * mm, y)
        p.curveTo(x + 2 * mm, y + 1 * mm, x, y + 3 * mm, x, y + 6.5 * mm)
        p.lineTo(x, y + 11 * mm)
        p.close()
        c.setFillColor(TEAL)
        c.drawPath(p, stroke=0, fill=1)
        c.setStrokeColor(colors.white)
        c.setLineWidth(1.4)
        c.line(x + 2.6 * mm, y + 6.6 * mm, x + 4.4 * mm, y + 4.6 * mm)
        c.line(x + 4.4 * mm, y + 4.6 * mm, x + 7.6 * mm, y + 8.6 * mm)
        c.setFillColor(colors.white)
        c.setFont("Helvetica-Bold", 14)
        c.drawString(x + 14 * mm, y + 6.4 * mm, "PROTEGO")
        c.setFont("Helvetica", 7.5)
        c.setFillColor(colors.HexColor("#9fc9c1"))
        c.drawString(x + 14 * mm, y + 2.4 * mm, "Agentic SOAR · Incident Report")
        c.setFont("Helvetica", 8)
        c.drawRightString(w - 18 * mm, y + 6.4 * mm, self.meta["id"])
        c.drawRightString(w - 18 * mm, y + 2.4 * mm, f"Generated {self.meta['generated']}")
        c.setFillColor(MUTED)
        c.setFont("Helvetica", 7.5)
        c.drawString(18 * mm, 10 * mm, f"PROTEGO · {self.meta['id']} · generated for {self.meta['user']}")
        c.drawRightString(w - 18 * mm, 10 * mm, f"Page {doc.page} of {self.meta.get('pages', '?')}")
        c.setStrokeColor(LINE)
        c.setLineWidth(0.5)
        c.line(18 * mm, 14 * mm, w - 18 * mm, 14 * mm)
        c.restoreState()


# ------------------------------------------------------------------ content
def _outputs(d):
    """Latest stored output per agent (agent_actions is durable; Redis may expire)."""
    out = {}
    for a in d.get("agent_actions") or []:
        o = a.get("output")
        if isinstance(o, str):
            try:
                o = json.loads(o)
            except ValueError:
                o = {"text": o}
        out[a["agent_name"]] = {**a, "output": o or {}}
    return out


def _story(d: dict, timeline, learning_events):
    inc = d.get("incident") or {}
    live = d.get("live_context") or {}
    raw = inc.get("raw_event") or live or {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = {}
    wazuh = raw.get("raw_log") or {}
    rule = wazuh.get("rule") or {}
    incident_id = inc.get("incident_id") or live.get("incident_id")
    title = inc.get("rule_description") or live.get("rule_description") or "Incident"
    sev = inc.get("severity", live.get("severity"))
    out = _outputs(d)
    tri, inv = out.get("triage", {}).get("output", {}), out.get("investigation", {}).get("output", {})
    rep = inv.get("ioc_reputation") or live.get("ioc_reputation") or {}
    metrics = d.get("metrics") or {}
    ap = d.get("approval") or {}
    case = d.get("case") or {}
    decision = (d.get("decision_log") or [None])[-1] or {}

    story = []
    # ---- title block
    story.append(Paragraph(esc(title), S["h1"]))
    band_name = band(sev)
    chips = [f'<font color="{SEV_COLOR[band_name].hexval().replace("0x", "#")}"><b>Severity {esc(sev if sev is not None else "?")}/10 · {band_name.upper()}</b></font>',
             f"Status: <b>{esc(words(inc.get('status') or 'unknown'))}</b>"]
    if inc.get("approval_status"):
        chips.append(f"Approval: <b>{esc(words(inc['approval_status']))}</b>")
    if inc.get("false_positive"):
        chips.append("<b>Marked as a false alarm</b>")
    story.append(Paragraph(" &nbsp;·&nbsp; ".join(chips), S["body"]))
    story.append(Spacer(1, 6))

    # ---- 1 summary
    story.append(Paragraph("1. Incident summary", S["h2"]))
    story.append(kv_table([
        ("Incident ID", incident_id), ("Title", title),
        ("Severity", f"{sev}/10 ({band_name})" if sev is not None else None),
        ("Confirmed severity (triage)", tri.get("confirmed_severity")),
        ("Status", words(inc.get("status"))),
        ("Detected", ts(inc.get("detected_at") or inc.get("created_at"))),
        ("Attack started (alert time)", ts(metrics.get("attack_start_time") or raw.get("timestamp"))),
        ("Response started", ts(metrics.get("response_start_time"))),
        ("Response complete", ts(metrics.get("response_complete_time"))),
        ("Closed", ts(inc.get("closed_at"))), ("Learned", ts(inc.get("learned_at"))),
        ("Time to detect (MTTD)", secs(metrics.get("mttd_seconds"))),
        ("Time to respond (MTTR)", secs(metrics.get("mttr_seconds"))),
        ("Final outcome", _outcome(inc, out, ap)),
    ]))

    # ---- 2 detection
    story.append(Paragraph("2. Detection details", S["h2"]))
    mitre = rule.get("mitre") or {}
    story.append(kv_table([
        ("Detection source", inc.get("event_source") or raw.get("event_source")),
        ("Wazuh rule", " · ".join(filter(None, [str(inc.get("rule_id") or raw.get("rule_id") or ""),
                                                 f"level {rule['level']}" if rule.get("level") is not None else ""]))),
        ("Rule description", rule.get("description") or title),
        ("MITRE ATT&CK technique", ", ".join(filter(None, [inc.get("mitre_technique")] +
                                                [f"{i} {n}" for i, n in zip(mitre.get("id") or [], mitre.get("technique") or [])
                                                 if i != inc.get("mitre_technique")]))),
        ("MITRE ATT&CK tactic", inc.get("mitre_tactic") or ", ".join(mitre.get("tactic") or [])),
        ("Kill-chain stages", " → ".join(raw.get("kill_chain_stages") or [])),
        ("Multi-stage attack", "Yes" if raw.get("is_multi_stage") else None),
        ("Alerts grouped", len(raw.get("correlated_event_ids") or []) or None),
        ("Anomaly score", None if raw.get("anomaly_score") is None else
         f"{float(raw['anomaly_score']):.3f} ({'anomalous' if raw.get('is_anomaly') else 'normal'})"),
        ("Event ID", raw.get("event_id")),
        ("Compliance tags", ", ".join(f"{k.upper()} {', '.join(v)}" for k, v in rule.items()
                                      if k in ("pci_dss", "gdpr", "hipaa", "nist_800_53") and v)),
    ]))
    if wazuh.get("full_log"):
        story.append(Paragraph("Original log line", S["h3"]))
        story.append(mono_block(wazuh["full_log"], 1500))

    # ---- 3 assets
    story.append(Paragraph("3. Affected host and assets", S["h2"]))
    agent = wazuh.get("agent") or {}
    story.append(kv_table([
        ("Host", inc.get("hostname") or raw.get("hostname")),
        ("Host IP (Wazuh agent)", agent.get("ip")), ("Wazuh agent ID", agent.get("id")),
        ("Destination IP", inc.get("destination_ip") or raw.get("destination_ip")),
        ("User account", inc.get("username") or raw.get("username")),
        ("Department", raw.get("user_department")),
        ("Asset criticality", inc.get("asset_criticality") or raw.get("asset_criticality")),
        ("Blast radius", " — ".join(filter(None, [tri.get("blast_radius"), tri.get("blast_radius_description")]))),
        ("Systems affected", tri.get("affected_systems_count")),
    ]) or para(NOT_RECORDED, "small"))

    # ---- 4 IOCs
    story.append(Paragraph("4. Indicators of compromise", S["h2"]))
    data = wazuh.get("data") or {}
    vt = rep.get("virustotal") or {}
    misp = rep.get("misp") or {}
    iocs = []
    sip = inc.get("source_ip") or raw.get("source_ip")
    if sip:
        geo = ", ".join(filter(None, [raw.get("geo_city"), raw.get("geo_country")]))
        rep_txt = vt.get("reputation") or ("skipped: " + vt["skipped"] if vt.get("skipped") else "")
        iocs.append(("IP address", sip, "Source" + (f" ({geo})" if geo else ""), rep_txt or "–"))
    dip = inc.get("destination_ip") or raw.get("destination_ip")
    if dip:
        iocs.append(("IP address", dip, "Destination", "–"))
    if inc.get("username") or raw.get("username"):
        iocs.append(("User account", inc.get("username") or raw.get("username"), "Account involved", "–"))
    for key, kind in (("command", "Command"), ("url", "URL"), ("domain", "Domain"), ("process_name", "Process"),
                      ("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256"), ("file", "File")):
        v = data.get(key) or raw.get(key)
        if v:
            iocs.append((kind, v, "From the alert", "–"))
    story.append(grid(["Type", "Value", "Context", "Reputation"],
                      [(a, Paragraph(f'<font face="Courier">{esc(b)}</font>', S["cell"]), c, e) for a, b, c, e in iocs],
                      [28 * mm, 62 * mm, 50 * mm, 34 * mm]) or para("No indicators were recorded.", "small"))

    # ---- 5 enrichment and investigation
    story.append(Paragraph("5. Enrichment and investigation", S["h2"]))
    fp = tri.get("false_positive_probability")
    ti = inv.get("ti_confidence")
    story.append(kv_table([
        ("Overall verdict", rep.get("overall_verdict")),
        ("Threat-intel confidence", None if ti is None else f"{round(float(ti) * 100)}%"),
        ("VirusTotal", None if not vt else vt.get("skipped") and f"Skipped: {vt['skipped']}" or
         (vt.get("error") and "Could not be reached") or
         f"{vt.get('reputation', '?')} — {vt.get('malicious_count', 0)} of {vt.get('total_engines', '?')} engines malicious"
         + (f", owner {vt['as_owner']}" if vt.get("as_owner") not in (None, "unknown") else "")),
        ("MISP", None if not misp else ("Could not be reached" if misp.get("error") else
                                         f"Known indicator, threat level {misp.get('threat_level')}" if misp.get("found")
                                         else "Not known to MISP")),
        ("Lateral movement", None if "lateral_movement_detected" not in inv else
         ("Detected" if inv["lateral_movement_detected"] else "Not detected")),
        ("False-alarm probability", None if fp is None else f"{round(float(fp) * 100)}%"),
        ("Triage reasoning", tri.get("reasoning")),
        ("Recommended next step", words(tri.get("escalation_decision"))),
    ]) or para("No enrichment results were stored for this incident.", "small"))
    if inv.get("summary") or inv.get("findings"):
        story.append(Paragraph("Investigation notes", S["h3"]))
        story += markdown(inv.get("summary") or json.dumps(inv.get("findings"), default=str))

    # ---- 6 orchestrator analysis
    story.append(Paragraph("6. AI analysis and plan", S["h2"]))
    plan = decision.get("task_plan") or {}
    if isinstance(plan, str):
        try:
            plan = json.loads(plan)
        except ValueError:
            plan = {}
    if decision:
        story.append(kv_table([
            ("Planned by", "LLM orchestrator" if decision.get("planner") not in (None, "fallback") else "Fallback rules"),
            ("Planned at", ts(decision.get("created_at"))),
            ("Agent sequence", " → ".join(plan.get("agent_sequence") or [a.get("agent") for a in plan.get("actions", [])])),
        ]))
        if decision.get("reasoning_summary"):
            story.append(Paragraph("Reasoning", S["h3"]))
            story += markdown(decision["reasoning_summary"])
    else:
        story.append(para("No plan was recorded.", "small"))

    tasks = d.get("tasks") or []
    if tasks:
        story.append(Paragraph("Agent tasks", S["h3"]))
        story.append(grid(["Agent", "Task", "Result", "Time", "Note"],
                          [(words(t.get("agent")).title(), words(t.get("action")), words(t.get("state")).title(),
                            ts(t.get("at")), words(t.get("error") or "")[:160]) for t in tasks],
                          [26 * mm, 46 * mm, 24 * mm, 38 * mm, 40 * mm]))

    # ---- 7 response and containment
    story.append(Paragraph("7. Response and containment", S["h2"]))
    acts = []
    for agent in ("response", "containment"):
        o = out.get(agent, {}).get("output") or {}
        if o.get("skipped"):
            acts.append((agent.title(), "No action", o.get("source_ip") or o.get("target_vm") or "", "Skipped", o.get("reason") or ""))
        for a in (o.get("actions_taken") or []) + (o.get("containment_results") or []):
            if not isinstance(a, dict):
                continue
            result = "Skipped" if a.get("skipped") else "Done" if a.get("success") else "Failed"
            acts.append((agent.title(), words(a.get("action") or a.get("primitive")),
                         a.get("target_vm") or a.get("vm") or a.get("username") or a.get("ip") or "",
                         result, a.get("reason") or a.get("error") or a.get("output") or ""))
    story.append(grid(["Agent", "Action", "Target", "Result", "Details"],
                      [(a, b, c, r, str(e)[:200]) for a, b, c, r, e in acts],
                      [24 * mm, 32 * mm, 34 * mm, 18 * mm, 66 * mm])
                 or para(_no_action_text(d.get("tasks") or []), "small"))
    checks = d.get("verification") or []
    if checks:
        story.append(Paragraph("Verification that the changes stayed in place", S["h3"]))
        story.append(grid(["Change", "Target", "Checks", "Last result", "Re-applied", "Last check"],
                          [(words(c.get("check_type")), c.get("target"), c.get("check_count"),
                            "In place" if c.get("last_check_ok") else "Not in place" if c.get("last_check_ok") is False else "Waiting",
                            c.get("reapply_count") or 0, ts(c.get("verified_at"))) for c in checks],
                          [32 * mm, 34 * mm, 15 * mm, 25 * mm, 20 * mm, 48 * mm]))

    # ---- 8 approval
    story.append(Paragraph("8. Analyst approval", S["h2"]))
    if ap:
        story.append(kv_table([
            ("Decision", words(ap.get("status")).title()), ("Analyst", ap.get("analyst_id")),
            ("Requested", ts(ap.get("created_at"))), ("Decided", ts(ap.get("decided_at"))),
            ("Reason for approval", ap.get("reason_for_approval")),
            ("Proposed action", ap.get("proposed_action")),
            ("Analyst's reason", ap.get("decision_reason")),
            ("Action released", ts(ap.get("released_at")) or ("Not released" if ap.get("status") in ("REJECTED", "EXPIRED") else None)),
            ("Workflow resumed", ts(ap.get("resumed_at"))),
            ("Action fingerprint (SHA-256)", ap.get("action_hash")),
        ]))
    else:
        story.append(para("No human approval was required for this incident.", "small"))

    # ---- 9 notification
    story.append(Paragraph("9. Case management and notification", S["h2"]))
    notes = d.get("notifications") or []
    story.append(kv_table([
        ("TheHive case", f"#{case['case_number']} ({case.get('case_url') or case.get('case_id')})" if case.get("case_number")
         else "Not created" if notes else None),
        ("Slack messages sent", sum(1 for n in notes if n.get("slack_status") == "sent") if notes else None),
        ("TheHive updates delivered", f"{sum(1 for n in notes if n.get('thehive_status') == 'sent')} of "
                                      f"{sum(1 for n in notes if n.get('thehive_status') != 'skipped')}" if notes else None),
    ]) or para(NOT_RECORDED, "small"))
    report = (out.get("notification", {}).get("output") or {}).get("analyst_report")
    if report:
        story.append(Paragraph("Analyst report written by the Notification Agent", S["h3"]))
        story += markdown(report)

    # ---- 10 resolution
    story.append(Paragraph("10. Resolution and lessons learned", S["h2"]))
    pm = (d.get("postmortem") or {}).get("report")
    if pm:
        story.append(Paragraph("Post-mortem (Learning Agent)", S["h3"]))
        story += markdown(pm)
    recs = d.get("recommendations") or []
    if recs:
        story.append(Paragraph("Rule-tuning suggestions", S["h3"]))
        story += [Paragraph(esc(r.get("message", r)) if isinstance(r, dict) else esc(r), S["bullet"], bulletText="•") for r in recs]
    if learning_events:
        story.append(Paragraph("Learning steps", S["h3"]))
        story.append(grid(["Step", "Result", "Details", "Time"],
                          [(words(e["stage"]).capitalize(), e["status"], e.get("detail") or "", ts(e["created_at"]))
                           for e in learning_events], [34 * mm, 16 * mm, 84 * mm, 40 * mm]))
    if not (pm or recs or learning_events):
        story.append(para("The Learning Agent has not processed this incident yet.", "small"))

    notes_rows = d.get("notes") or []
    if notes_rows:
        story.append(Paragraph("11. Analyst notes", S["h2"]))
        story.append(grid(["Analyst", "Kind", "Note", "Time"],
                          [(n.get("analyst"), words(n.get("kind")), n.get("note") or "", ts(n.get("created_at"))) for n in notes_rows],
                          [28 * mm, 26 * mm, 80 * mm, 40 * mm]))

    if timeline:
        story.append(Paragraph(f"{12 if notes_rows else 11}. Timeline", S["h2"]))
        story.append(grid(["Time", "Step", "By", "Details"],
                          [(ts(e.get("at")), words(e.get("kind")).capitalize(), e.get("actor") or "",
                            (words(e.get("text") or "") + (f" ({words(e['detail'])})" if e.get("detail") else ""))[:300])
                           for e in timeline], [40 * mm, 34 * mm, 26 * mm, 74 * mm]))

    return [s for s in story if s is not None], incident_id, title


def build(d: dict, timeline, learning_events, user: str) -> bytes:
    _, incident_id, title = _story(d, timeline, learning_events)
    meta = {"id": incident_id, "title": title, "user": user,
            "generated": datetime.now(timezone.utc).strftime("%d %b %Y %H:%M UTC")}
    # Flowables change while laid out, so each pass gets a fresh story.
    # The first pass counts pages so the footer can say "page n of N".
    doc = Doc(io.BytesIO(), meta)
    doc.build(_story(d, timeline, learning_events)[0])
    meta["pages"] = doc.page
    buf = io.BytesIO()
    Doc(buf, meta).build(_story(d, timeline, learning_events)[0])
    return buf.getvalue()


def _no_action_text(tasks):
    held = [t.get("agent") for t in tasks if t.get("agent") in ("response", "containment") and t.get("state") == "held"]
    if held:
        return f"No action ran: {' and '.join(held)} {'were' if len(held) > 1 else 'was'} held by the approval decision."
    return "No response or containment action was recorded."


def _outcome(inc, out, ap):
    if inc.get("false_positive"):
        return "Closed as a false alarm"
    if ap.get("status") == "REJECTED":
        return "Analyst rejected the proposed response; no change was made"
    if ap.get("status") == "EXPIRED":
        return "Approval timed out; no change was made"
    done = [a for agent in ("response", "containment")
            for a in ((out.get(agent, {}).get("output") or {}).get("actions_taken") or [])
            if isinstance(a, dict) and a.get("success")]
    if done:
        return f"{len(done)} response action(s) applied"
    if inc.get("status") in ("closed", "learned"):
        return "Closed without a response action"
    return None
