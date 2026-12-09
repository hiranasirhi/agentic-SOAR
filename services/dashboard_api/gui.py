"""Read models used only by the GUI. Everything comes from PostgreSQL, Redis or
Kafka: no sample data anywhere."""

import json
from datetime import datetime, timedelta

from shared.constants import APPROVAL_GATED_AGENTS

EPOCH = datetime(1970, 1, 1)


def since(hours: int):
    return datetime.utcnow() - timedelta(hours=min(hours, 24 * 3650)) if hours > 0 else EPOCH


def task_outcomes(query, redis_client, start):
    """One row per agent task. A recorded result (agent_actions) wins, then live
    Redis state. Plan tasks blocked by an analyst or a timeout are 'held'."""
    tasks = {}
    rows = query("""
        SELECT a.id, a.task_id, a.agent_name, a.incident_id, a.action, a.success, a.output,
               a.error_message, a.executed_at, i.rule_description, i.severity
        FROM agent_actions a LEFT JOIN incidents i ON i.incident_id = a.incident_id
        WHERE a.executed_at >= %s ORDER BY a.executed_at
    """, (start,))
    for r in rows:
        out = r["output"] if isinstance(r["output"], dict) else {}
        state = "completed" if r["success"] else "failed"
        if r["success"] and out.get("skipped") is True:
            state = "skipped"
        elif not r["success"] and str(r["error_message"] or "").startswith("approval_"):
            state = "held"
        tasks[r["task_id"] or f"row-{r['id']}"] = {
            "task_id": r["task_id"], "agent": r["agent_name"], "incident_id": r["incident_id"],
            "action": r["action"], "state": state, "error": r["error_message"], "at": r["executed_at"],
            "rule_description": r["rule_description"], "severity": r["severity"]}
    plans = query("""
        SELECT DISTINCT ON (d.incident_id) d.incident_id, d.task_plan, d.created_at,
               i.status, i.approval_status, i.rule_description, i.severity
        FROM decision_logs d LEFT JOIN incidents i ON i.incident_id = d.incident_id
        WHERE d.created_at >= %s ORDER BY d.incident_id, d.created_at DESC
    """, (start,))
    for p in plans:
        plan = p["task_plan"]
        if isinstance(plan, str):
            plan = json.loads(plan)
        for a in (plan or {}).get("actions", []):
            tid = a.get("task_id")
            if not tid or tid in tasks:
                continue
            live = redis_client.get(f"task_status:{tid}")
            if a.get("agent") in APPROVAL_GATED_AGENTS and p["approval_status"] in ("rejected", "timeout"):
                state = "held"
            elif p["status"] in ("closed", "learned") or live == "failed":
                state = "cancelled"
            elif live in ("running", "completed"):
                state = live
            else:
                state = "pending"
            tasks[tid] = {"task_id": tid, "agent": a.get("agent"), "incident_id": p["incident_id"],
                          "action": a.get("action"), "state": state, "error": None, "at": p["created_at"],
                          "rule_description": p["rule_description"], "severity": p["severity"]}
    return sorted(tasks.values(), key=lambda t: t["at"], reverse=True)


def count_states(tasks):
    states = {}
    for t in tasks:
        states[t["state"]] = states.get(t["state"], 0) + 1
    return states


def activity(query, limit: int):
    return query("""
        SELECT * FROM (
            SELECT 'incident' AS kind, created_at AS at, incident_id, NULL::text AS actor,
                   rule_description AS text, severity::text AS extra FROM incidents
            UNION ALL
            SELECT 'plan', created_at, incident_id, planner, reasoning_summary, NULL FROM decision_logs
            UNION ALL
            SELECT CASE WHEN success THEN 'action_ok' ELSE 'action_fail' END, executed_at, incident_id,
                   agent_name, action, error_message FROM agent_actions
            UNION ALL
            SELECT 'analyst', created_at, incident_id, analyst, note, kind FROM analyst_notes
            UNION ALL
            SELECT 'healing', recovered_at, NULL, agent_name, event_type, recovery_time_seconds::text
              FROM healing_events
            UNION ALL
            SELECT CASE WHEN last_check_ok THEN 'verify_ok' ELSE 'verify_fail' END, verified_at, incident_id,
                   check_type, target, last_check_reason FROM expected_state WHERE verified_at IS NOT NULL
            UNION ALL
            SELECT CASE WHEN status = 'failed' THEN 'learn_fail' ELSE 'learn_ok' END, created_at::timestamp,
                   incident_id, actor, stage, detail FROM learning_events
              WHERE stage IN ('embedding_indexed', 'retrieval', 'learned', 'fp_pattern_stored', 'failed')
        ) e WHERE at IS NOT NULL ORDER BY at DESC LIMIT %s
    """, (max(1, min(limit, 300)),))


def overview(query, redis_client, hours: int):
    start, now = since(hours), datetime.utcnow()
    k = query("""
        SELECT COUNT(*) FILTER (WHERE status NOT IN ('closed', 'learned')) AS active,
               COUNT(*) FILTER (WHERE severity >= 9 AND status NOT IN ('closed', 'learned')) AS critical,
               COUNT(*) FILTER (WHERE severity >= 7 AND severity < 9 AND status NOT IN ('closed', 'learned')) AS high,
               COUNT(*) FILTER (WHERE status NOT IN ('closed', 'learned') AND assigned_to IS NULL) AS unassigned
        FROM incidents
    """, one=True)
    rows = query("SELECT created_at, closed_at, severity, status, false_positive FROM incidents "
                 "WHERE created_at >= %s OR closed_at >= %s", (start, start))
    resolved_rows = [r for r in rows if r["closed_at"] and r["closed_at"] >= start]
    rows = [r for r in rows if r["created_at"] >= start]
    if hours <= 0:
        start = min((r["created_at"] for r in rows), default=now - timedelta(days=1))
    span = max((now - start).total_seconds(), 3600)
    sizes = (300, 900, 3600, 10800, 21600, 86400, 604800, 2592000)
    size = next((s for s in sizes if span / s <= 32), sizes[-1])
    first, last = (int((t - EPOCH).total_seconds() // size) for t in (start, now))
    series = [{"t": (EPOCH + timedelta(seconds=b * size)).isoformat(), "low": 0, "medium": 0, "critical": 0,
               "resolved": 0} for b in range(first, last + 1)]
    for r in resolved_rows:
        i = int((r["closed_at"] - EPOCH).total_seconds() // size) - first
        if 0 <= i < len(series):
            series[i]["resolved"] += 1
    for r in rows:
        i = int((r["created_at"] - EPOCH).total_seconds() // size) - first
        sev = r["severity"] or 0
        if 0 <= i < len(series):
            series[i]["critical" if sev >= 9 else "medium" if sev >= 4 else "low"] += 1

    def top(col):
        return query(f"""SELECT {col} AS name, COUNT(*) AS n FROM incidents
                         WHERE created_at >= %s AND {col} IS NOT NULL
                         GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 6""", (start,))

    return {
        "bucket_seconds": size,
        "active_incidents": k["active"], "critical_active": k["critical"],
        "pending_approvals": redis_client.scard("approvals:pending"),
        "total_incidents": len(rows),
        "critical_total": sum(1 for r in rows if (r["severity"] or 0) >= 9),
        "high_active": k["high"], "unassigned_active": k["unassigned"],
        "resolved_total": len(resolved_rows),
        "false_positive_total": sum(1 for r in rows if r["false_positive"]),
        "status_counts": count_states([{"state": r["status"] or "open"} for r in rows]),
        "topology": topology(query, start),
        "severity_series": series,
        "task_states": count_states(task_outcomes(query, redis_client, start)),
        "top_sources": top("source_ip"), "top_hosts": top("hostname"),
        "techniques": query("""
            SELECT mitre_technique AS name, MAX(mitre_tactic) AS tactic, COUNT(*) AS n FROM incidents
            WHERE created_at >= %s AND mitre_technique IS NOT NULL
            GROUP BY 1 ORDER BY 3 DESC, 1 LIMIT 6""", (start,)),
        "activity": activity(query, 14),
    }


def topology(query, start, limit: int = 40):
    """Attacker IP -> targeted host -> ATT&CK technique, from stored incidents only.
    Each link carries how many incidents it stands for and their highest severity."""
    links = query("""
        SELECT source_ip AS src, COALESCE(hostname, destination_ip) AS host, mitre_technique AS tech,
               MAX(mitre_tactic) AS tactic, COUNT(*) AS n, MAX(severity) AS sev,
               BOOL_OR(status NOT IN ('closed', 'learned')) AS active
        FROM incidents
        WHERE created_at >= %s AND source_ip IS NOT NULL AND COALESCE(hostname, destination_ip) IS NOT NULL
        GROUP BY 1, 2, 3 ORDER BY MAX(created_at) DESC LIMIT %s""", (start, limit))
    return {"links": links}


def agents(query, redis_client, health, hours: int, limit: int):
    tasks = task_outcomes(query, redis_client, since(hours))
    learned = query("SELECT COUNT(*) AS n, MAX(learned_at) AS last FROM incidents WHERE learned_at >= %s",
                    (since(hours),), one=True)
    out = []
    for h in health:
        mine = [t for t in tasks if t["agent"] == h["agent"]]
        row = {**h, "states": count_states(mine), "running": [t for t in mine if t["state"] == "running"],
               "last_at": mine[0]["at"] if mine else None, "last_action": mine[0]["action"] if mine else None}
        if h["agent"] == "learning":
            row.update(states={"completed": learned["n"]} if learned["n"] else {}, last_at=learned["last"],
                       last_action="incident learned" if learned["n"] else None)
        out.append(row)
    return {"agents": out, "tasks": tasks[:max(1, min(limit, 500))]}


# The Learning Agent's real steps, in the order it runs them. Retrieval is done by
# the orchestrator while planning, with the knowledge the Learning Agent stored.
LEARNING_STAGES = [
    ("ingested", "Incident ingested"),
    ("features_extracted", "Features extracted"),
    ("verification_wait", "Outcome verified"),
    ("metrics_recorded", "Metrics recorded"),
    ("embedding_generated", "Embedding generated"),
    ("embedding_indexed", "Indexed in ChromaDB"),
    ("postmortem_generated", "Post-mortem written"),
    ("recommendations", "Rule suggestions"),
    ("learned", "Marked learned"),
]
KNOWLEDGE_STAGES = [("retrieval", "Knowledge retrieved"), ("fp_pattern_stored", "False-alarm pattern stored"),
                    ("rule_tuning", "Rule tuning updated"), ("failed", "Learning failed")]


def learning(query, memory: dict, hours: int):
    start = since(hours)
    stages = {r["stage"]: r for r in query("""
        SELECT stage,
               COUNT(*) FILTER (WHERE status = 'ok') AS ok,
               COUNT(*) FILTER (WHERE status = 'failed') AS failed,
               COUNT(*) FILTER (WHERE status = 'skipped') AS skipped,
               MAX(created_at) AS last_at,
               MAX(created_at) FILTER (WHERE status = 'ok') AS last_ok_at,
               ROUND(AVG(duration_ms) FILTER (WHERE status = 'ok')) AS avg_ms
        FROM learning_events WHERE created_at >= %s GROUP BY stage""", (start,))}

    def stage_rows(spec):
        return [{"stage": k, "label": label, **{f: (stages.get(k) or {}).get(f) for f in
                                                ("ok", "failed", "skipped", "last_at", "last_ok_at", "avg_ms")}}
                for k, label in spec]

    def n(stage, field="ok"):
        return (stages.get(stage) or {}).get(field) or 0

    inc = query("""
        SELECT COUNT(*) FILTER (WHERE learned_at >= %s) AS learned,
               COUNT(*) FILTER (WHERE learned_at IS NULL AND status = 'closed') AS waiting,
               COUNT(*) FILTER (WHERE learned_at IS NOT NULL) AS learned_ever,
               MAX(learned_at) AS last_learned
        FROM incidents""", (start,), one=True)
    retrieval = query("""
        SELECT COUNT(*) FILTER (WHERE (data->>'kept')::int > 0) AS with_matches,
               COUNT(*) FILTER (WHERE (data->>'false_positive_match')::boolean) AS fp_matches,
               ROUND(AVG((data->>'top_similarity')::numeric), 3) AS avg_top_similarity
        FROM learning_events WHERE stage = 'retrieval' AND status = 'ok' AND created_at >= %s""", (start,), one=True)
    dims = query("""SELECT data->>'dimensions' AS d, data->>'model' AS m FROM learning_events
                    WHERE stage = 'embedding_generated' AND status = 'ok' ORDER BY id DESC LIMIT 1""", one=True)
    days = query("""
        SELECT date_trunc('day', created_at) AS t,
               COUNT(*) FILTER (WHERE status = 'ok' AND stage IN ('embedding_indexed', 'fp_pattern_stored')) AS stored,
               COUNT(*) FILTER (WHERE status = 'ok' AND stage = 'retrieval') AS retrieved,
               COUNT(*) FILTER (WHERE status = 'failed') AS failed
        FROM learning_events WHERE created_at >= %s AND created_at >= NOW() - INTERVAL '14 days'
        GROUP BY 1 ORDER BY 1""", (start,))
    return {
        "memory": memory,
        "tracking_since": query("SELECT MIN(created_at) AS t FROM learning_events", one=True)["t"],
        "totals": {
            "processed": inc["learned"], "processed_ever": inc["learned_ever"], "waiting": inc["waiting"],
            "last_learned": inc["last_learned"],
            "embeddings_generated": n("embedding_generated") + n("fp_pattern_stored"),
            "embeddings_indexed": n("embedding_indexed") + n("fp_pattern_stored"),
            "indexing_failed": n("embedding_indexed", "failed") + n("embedding_generated", "failed"),
            "retrievals": n("retrieval"), "retrievals_with_matches": retrieval["with_matches"],
            "fp_matches": retrieval["fp_matches"], "avg_top_similarity": retrieval["avg_top_similarity"],
            "postmortems": query("SELECT COUNT(*) AS n FROM postmortems WHERE created_at >= %s", (start,), one=True)["n"],
            "recommendations": query("SELECT COUNT(*) AS n FROM rule_tuning WHERE created_at >= %s", (start,), one=True)["n"],
            "failures": sum((r.get("failed") or 0) for r in stages.values()),
            "embedding_dimensions": int(dims["d"]) if dims and dims["d"] else None,
            "embedding_model": (dims or {}).get("m") or memory.get("embedding_model"),
        },
        "pipeline": stage_rows(LEARNING_STAGES),
        "knowledge": stage_rows(KNOWLEDGE_STAGES),
        "days": days,
        "waiting": query("""SELECT incident_id, rule_description, severity, closed_at FROM incidents
                            WHERE status = 'closed' AND learned_at IS NULL ORDER BY closed_at NULLS LAST LIMIT 10"""),
        "events": query("""SELECT id, incident_id, stage, status, actor, detail, duration_ms, data, created_at
                           FROM learning_events WHERE created_at >= %s ORDER BY id DESC LIMIT 80""", (start,)),
        "failures": query("""SELECT id, incident_id, stage, actor, detail, created_at FROM learning_events
                             WHERE status = 'failed' AND created_at >= %s ORDER BY id DESC LIMIT 15""", (start,)),
    }
