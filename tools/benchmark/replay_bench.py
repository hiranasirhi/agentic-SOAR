"""
Replay benchmark: measures PROTEGO's own processing time, stage by stage.

It publishes Wazuh-shaped alerts (tools/benchmark/fixtures.py) to `raw-alerts`
and follows each one through the platform:

    injected -> incident published to `incidents` -> plan stored
             -> triage / investigation / response / containment results
             -> environment verification (expected_state.first_ok_at)
             -> incident closed

What it measures, and what it does not:

  * pipeline_s   raw-alerts -> `incidents` publication. This is PROTEGO's part
                 of MTTD (normalize + enrich + detect). The proposal's MTTD also
                 includes the attack -> Wazuh -> poller part, which only the
                 lab harness (tools/evaluation/harness.py) can measure.
  * mttr_s       incident publication -> first VERIFIED-OK expected_state, the
                 proposal's definition. Null when nothing was verified in a real
                 target environment (no lab VM reachable): such runs are
                 reported as "not verified", never as a response time.
  * The alerts are synthetic. Precision/recall here are of PROTEGO's detection
    logic on these alerts, not of Wazuh on real attacks.

Run (from the repository root):
    docker compose --profile tools run --rm bench --fixtures lab --repeat 3
    docker compose --profile tools run --rm bench --fixtures legacy --label before
Results go to tools/benchmark/results/<label>-<run>.json and .md.
"""

import argparse
import json
import os
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone

import psycopg2
import psycopg2.extras
from kafka import KafkaConsumer, KafkaProducer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures import FIXTURE_SETS, benign_set  # noqa: E402

KAFKA = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "kafka:29092")
RESULTS_DIR = os.environ.get("BENCH_RESULTS_DIR", "/results")


def pg_dsn():
    return os.environ.get("POSTGRES_DSN") or (
        f"host={os.environ.get('POSTGRES_HOST', 'postgres')} port={os.environ.get('POSTGRES_PORT', '5432')} "
        f"dbname={os.environ.get('POSTGRES_DB', 'soar_db')} user={os.environ.get('POSTGRES_USER', 'soar_user')} "
        f"password={os.environ.get('POSTGRES_PASSWORD', '')}")


def epoch(value):
    """Naive timestamps in this platform are UTC (every container runs TZ=UTC)."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


def pct(values, p):
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    k = (len(values) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(values) - 1)
    return values[lo] + (values[hi] - values[lo]) * (k - lo)


def summarize(values):
    values = [v for v in values if v is not None]
    if not values:
        return {"n": 0}
    return {"n": len(values), "mean": round(statistics.mean(values), 3),
            "median": round(statistics.median(values), 3),
            "p90": round(pct(values, 0.9), 3), "max": round(max(values), 3),
            "min": round(min(values), 3)}


# ------------------------------------------------------------------ run

def inject(fixtures, spacing):
    producer = KafkaProducer(bootstrap_servers=KAFKA, acks="all", linger_ms=0,
                             value_serializer=lambda m: json.dumps(m).encode())
    for fx in fixtures:
        fx["injected_at"] = time.time()
        producer.send("raw-alerts", fx["alert"]).get(timeout=10)
        if spacing:
            time.sleep(spacing)
    producer.flush()
    producer.close()


def wait_for_incidents(consumer, fixtures, timeout):
    """Map each fixture to the incident the detection engine published for it."""
    by_alert = {fx["alert"]["id"]: fx for fx in fixtures}
    deadline = time.time() + timeout
    while time.time() < deadline and any("incident_id" not in fx for fx in fixtures if fx["malicious"]):
        batches = consumer.poll(timeout_ms=500)
        for records in batches.values():
            for rec in records:
                try:
                    inc = json.loads(rec.value.decode())
                except Exception:
                    continue
                ids = set(map(str, inc.get("correlated_event_ids") or [])) | {str(inc.get("event_id"))}
                for alert_id in ids & set(by_alert):
                    fx = by_alert[alert_id]
                    if "incident_id" in fx:
                        continue
                    fx["incident_id"] = inc.get("incident_id")
                    fx["published_at"] = rec.timestamp / 1000.0
                    fx["detected_technique"] = inc.get("mitre_technique")
                    fx["composite_severity"] = inc.get("composite_severity")
                    fx["stage_ts"] = inc.get("pipeline_ts") or {}
    # benign alerts: give stragglers a few more seconds to show up as FPs
    end = time.time() + 3
    while time.time() < end:
        for records in consumer.poll(timeout_ms=500).values():
            for rec in records:
                try:
                    inc = json.loads(rec.value.decode())
                except Exception:
                    continue
                ids = set(map(str, inc.get("correlated_event_ids") or [])) | {str(inc.get("event_id"))}
                for alert_id in ids & set(by_alert):
                    fx = by_alert[alert_id]
                    if "incident_id" not in fx:
                        fx["incident_id"] = inc.get("incident_id")
                        fx["published_at"] = rec.timestamp / 1000.0
                        fx["detected_technique"] = inc.get("mitre_technique")


def collect_downstream(conn, fx):
    iid = fx["incident_id"]
    out = {}
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT status, closed_at, detected_at, created_at, approval_required, severity "
                    "FROM incidents WHERE incident_id=%s", (iid,))
        row = cur.fetchone() or {}
        out.update(status=row.get("status"), closed_at=epoch(row.get("closed_at")),
                   approval_required=row.get("approval_required"), db_severity=row.get("severity"),
                   db_inserted_at=epoch(row.get("created_at")))
        cur.execute("SELECT planner, created_at, task_plan FROM decision_logs WHERE incident_id=%s "
                    "ORDER BY created_at LIMIT 1", (iid,))
        row = cur.fetchone() or {}
        out.update(planner=row.get("planner"), planned_at=epoch(row.get("created_at")),
                   plan_actions=[a.get("agent") for a in (row.get("task_plan") or {}).get("actions", [])])
        cur.execute("SELECT agent_name, action, success, output, executed_at FROM agent_actions "
                    "WHERE incident_id=%s ORDER BY executed_at", (iid,))
        agents = {}
        for r in cur.fetchall():
            agents.setdefault(r["agent_name"], {
                "done_at": epoch(r["executed_at"]), "success": r["success"],
                "status": (r["output"] or {}).get("status") if isinstance(r["output"], dict) else None})
        out["agents"] = agents
        cur.execute("SELECT MIN(first_ok_at) AS ok, MIN(first_verified_at) AS checked, COUNT(*) AS n "
                    "FROM expected_state WHERE incident_id=%s", (iid,))
        row = cur.fetchone() or {}
        out.update(verified_ok_at=epoch(row.get("ok")), first_check_at=epoch(row.get("checked")),
                   expected_state_rows=row.get("n"))
        cur.execute("SELECT approval_id, created_at, decided_at, status FROM approval_requests "
                    "WHERE incident_id=%s ORDER BY created_at LIMIT 1", (iid,))
        row = cur.fetchone() or {}
        out.update(approval_status=row.get("status"), approval_opened_at=epoch(row.get("created_at")),
                   approval_decided_at=epoch(row.get("decided_at")))
        if _has_timings(cur):
            cur.execute("SELECT stage, ts FROM incident_timings WHERE incident_id=%s", (iid,))
            out["timings"] = {r["stage"]: epoch(r["ts"]) for r in cur.fetchall()}
    return out


_timings_table = None


def _has_timings(cur):
    global _timings_table
    if _timings_table is None:
        cur.execute("SELECT to_regclass('public.incident_timings') IS NOT NULL AS ok")
        _timings_table = bool(cur.fetchone()["ok"])
    return _timings_table


def follow(conn, fixtures, timeout):
    """Wait until every detected incident is closed (or the timeout)."""
    deadline = time.time() + timeout
    pending = [fx for fx in fixtures if fx.get("incident_id")]
    while pending and time.time() < deadline:
        conn.rollback()
        for fx in list(pending):
            fx["downstream"] = collect_downstream(conn, fx)
            d = fx["downstream"]
            if d.get("status") in ("closed", "learned") and (
                    not d.get("expected_state_rows") or d.get("first_check_at")):
                pending.remove(fx)
        time.sleep(1)
    conn.rollback()
    for fx in fixtures:
        if fx.get("incident_id"):
            fx["downstream"] = collect_downstream(conn, fx)


def derive(fx):
    """Per-incident durations in seconds, all relative to incident publication."""
    r = {"scenario_id": fx["scenario_id"], "environment": fx["environment"],
         "expected_technique": fx["expected_technique"], "malicious": fx["malicious"],
         "detected": bool(fx.get("incident_id")), "incident_id": fx.get("incident_id"),
         "detected_technique": fx.get("detected_technique"),
         "composite_severity": fx.get("composite_severity")}
    if not fx.get("incident_id"):
        return r
    pub = fx["published_at"]
    d = fx.get("downstream") or {}
    rel = lambda t: round(t - pub, 3) if t else None  # noqa: E731
    r["technique_correct"] = fx.get("detected_technique") == fx["expected_technique"]
    r["pipeline_s"] = round(pub - fx["injected_at"], 3)
    r["planner"] = d.get("planner")
    r["plan_s"] = rel(d.get("planned_at"))
    for agent, info in (d.get("agents") or {}).items():
        r[f"{agent}_s"] = rel(info["done_at"])
        r[f"{agent}_status"] = info.get("status") or ("ok" if info.get("success") else "failed")
    r["approval_required"] = d.get("approval_required")
    r["approval_status"] = d.get("approval_status")
    r["approval_wait_s"] = (round(d["approval_decided_at"] - d["approval_opened_at"], 3)
                            if d.get("approval_decided_at") and d.get("approval_opened_at") else None)
    r["first_check_s"] = rel(d.get("first_check_at"))
    r["mttr_s"] = rel(d.get("verified_ok_at"))           # proposal definition: verified only
    r["verified"] = d.get("verified_ok_at") is not None
    r["closed_s"] = rel(d.get("closed_at"))
    r["status"] = d.get("status")
    r["stage_ts"] = fx.get("stage_ts") or {}
    r["timings"] = d.get("timings") or {}
    return r


def stage_breakdown(rows):
    """Mean per-hop latency from the stage timestamps stamped by each service."""
    hops = [("injected", "normalizer_in"), ("normalizer_in", "normalizer_out"),
            ("normalizer_out", "enricher_in"), ("enricher_in", "enricher_out"),
            ("enricher_out", "detection_in"), ("detection_in", "detection_out")]
    out = {}
    for a, b in hops:
        vals = []
        for r in rows:
            ts = dict(r.get("stage_ts") or {})
            ts.setdefault("injected", r.get("_injected"))
            if ts.get(a) and ts.get(b):
                vals.append(ts[b] - ts[a])
        if vals:
            out[f"{a}->{b}"] = summarize(vals)
    return out


def report(label, args, rows, started):
    mal = [r for r in rows if r["malicious"]]
    ben = [r for r in rows if not r["malicious"]]
    tp = sum(1 for r in mal if r["detected"])
    fn = len(mal) - tp
    fp = sum(1 for r in ben if r["detected"])
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)) if precision and recall else None
    det = [r for r in mal if r["detected"]]
    sev_1_8 = [r for r in det if (r.get("composite_severity") or 0) <= 8]
    summary = {
        "label": label, "fixtures": args.fixtures, "repeat": args.repeat,
        "started_utc": datetime.fromtimestamp(started, timezone.utc).isoformat(),
        "git_commit": os.environ.get("GIT_COMMIT", ""),
        "counts": {"malicious": len(mal), "benign": len(ben), "tp": tp, "fn": fn, "fp": fp},
        "precision": precision, "recall": recall, "f1": f1,
        "technique_accuracy": (sum(1 for r in det if r.get("technique_correct")) / len(det)) if det else None,
        "pipeline_s": summarize([r.get("pipeline_s") for r in det]),
        "plan_s": summarize([r.get("plan_s") for r in det]),
        "triage_s": summarize([r.get("triage_s") for r in det]),
        "investigation_s": summarize([r.get("investigation_s") for r in det]),
        "response_s": summarize([r.get("response_s") for r in det]),
        "containment_s": summarize([r.get("containment_s") for r in det]),
        "notification_s": summarize([r.get("notification_s") for r in det]),
        "closed_s": summarize([r.get("closed_s") for r in det]),
        "mttr_verified_s_all": summarize([r.get("mttr_s") for r in det]),
        "mttr_verified_s_sev_1_8": summarize([r.get("mttr_s") for r in sev_1_8]),
        "verified_count": sum(1 for r in det if r.get("verified")),
        "planners": {p: sum(1 for r in det if r.get("planner") == p) for p in {r.get("planner") for r in det}},
        "by_environment": {},
        "stage_breakdown": stage_breakdown(det),
    }
    for env in sorted({r["environment"] for r in rows if not str(r["environment"]).startswith("benign")} | {"linux", "windows"}):
        e = [r for r in det if r["environment"] == env]
        summary["by_environment"][env] = {
            "detected": len(e), "malicious": sum(1 for r in mal if r["environment"] == env),
            "pipeline_s": summarize([r.get("pipeline_s") for r in e]),
            "closed_s": summarize([r.get("closed_s") for r in e]),
            "mttr_verified_s": summarize([r.get("mttr_s") for r in e]),
        }
    return summary


def to_markdown(summary, rows):
    s = summary
    lines = [f"# Replay benchmark: {s['label']}", "",
             f"- fixtures: `{s['fixtures']}` x {s['repeat']}, started {s['started_utc']}",
             f"- precision {fmt(s['precision'])}, recall {fmt(s['recall'])}, F1 {fmt(s['f1'])}, "
             f"technique accuracy {fmt(s['technique_accuracy'])}",
             f"- counts: {s['counts']}", f"- planners: {s['planners']}",
             f"- verified responses: {s['verified_count']}", "",
             "| measure (s) | n | mean | median | p90 | max |", "|---|---|---|---|---|---|"]
    for k in ("pipeline_s", "plan_s", "triage_s", "investigation_s", "response_s", "containment_s",
              "notification_s", "closed_s", "mttr_verified_s_all", "mttr_verified_s_sev_1_8"):
        v = s[k]
        lines.append(f"| {k} | {v.get('n', 0)} | {fmt(v.get('mean'))} | {fmt(v.get('median'))} | "
                     f"{fmt(v.get('p90'))} | {fmt(v.get('max'))} |")
    if s["stage_breakdown"]:
        lines += ["", "| pipeline hop | n | mean | median | p90 | max |", "|---|---|---|---|---|---|"]
        for k, v in s["stage_breakdown"].items():
            lines.append(f"| {k} | {v['n']} | {fmt(v['mean'])} | {fmt(v['median'])} | {fmt(v['p90'])} | {fmt(v['max'])} |")
    lines += ["", "| scenario | env | detected | technique | sev | pipeline | plan | planner | triage | invest. | "
              "response | contain. | closed | verified MTTR | status |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append("| " + " | ".join(str(x) for x in [
            r["scenario_id"], r["environment"], r["detected"],
            f"{r.get('detected_technique')}/{r.get('expected_technique')}", r.get("composite_severity"),
            fmt(r.get("pipeline_s")), fmt(r.get("plan_s")), r.get("planner"), fmt(r.get("triage_s")),
            fmt(r.get("investigation_s")), f"{fmt(r.get('response_s'))} {r.get('response_status') or ''}",
            f"{fmt(r.get('containment_s'))} {r.get('containment_status') or ''}", fmt(r.get("closed_s")),
            fmt(r.get("mttr_s")) if r.get("verified") else "not verified", r.get("status")]) + " |")
    return "\n".join(lines) + "\n"


def fmt(v):
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.2f}"
    return str(v)


def retarget_linux(fixtures, host):
    """Point the Linux alerts at another host (name + its address on the
    compose network). Environment becomes e.g. 'linux-sim' in the report, so
    simulated-victim results are never mixed with real-lab ones."""
    import socket
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        ip = host
    for fx in fixtures:
        if not str(fx.get("environment", "")).startswith("linux"):
            continue
        fx["environment"] = host if fx["environment"] == "linux" else f"{fx['environment']}@{host}"
        alert = fx["alert"]
        agent = alert.get("agent") or {}
        old_ip = agent.get("ip")
        agent.update(name=host, ip=ip)
        data = alert.get("data") or {}
        for k in ("dest_ip", "dstip"):
            if data.get(k) == old_ip:
                data[k] = ip


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", choices=sorted(FIXTURE_SETS), default="lab")
    ap.add_argument("--benign", action="store_true", help="also replay benign events (precision)")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--spacing", type=float, default=1.0, help="seconds between alerts")
    ap.add_argument("--detect-timeout", type=int, default=60)
    ap.add_argument("--response-timeout", type=int, default=600)
    ap.add_argument("--label", default="run")
    ap.add_argument("--linux-host", default="",
                    help="send the Linux scenarios to this inventory host instead of linux-victim "
                         "(e.g. linux-sim, deploy/labsim); results are labelled with it")
    args = ap.parse_args()

    started = time.time()
    run_tag = uuid.uuid4().hex[:6]

    def open_consumer(rep):
        # A fresh consumer per repetition: the follow phase does not poll
        # Kafka for up to --response-timeout seconds, which kills a long-lived
        # consumer's heartbeat thread (kafka-python).
        c = KafkaConsumer("incidents", bootstrap_servers=KAFKA, group_id=f"bench-{run_tag}-{rep}",
                          auto_offset_reset="latest", enable_auto_commit=False)
        while not c.assignment():          # join the group before injecting
            c.poll(timeout_ms=500)
        c.seek_to_end()
        c.poll(timeout_ms=200)
        return c

    conn = psycopg2.connect(pg_dsn())
    rows = []
    try:
        for rep in range(args.repeat):
            run_id = f"bench-{run_tag}-{rep}"
            octet = (int(run_tag, 16) + rep) % 250
            fixtures = FIXTURE_SETS[args.fixtures](run_id, octet)
            if args.benign:
                fixtures += benign_set(run_id, octet)
            if args.linux_host:
                retarget_linux(fixtures, args.linux_host)
            consumer = open_consumer(rep)
            print(f"[bench] repetition {rep + 1}/{args.repeat}: injecting {len(fixtures)} alerts", flush=True)
            inject(fixtures, args.spacing)
            try:
                wait_for_incidents(consumer, fixtures, args.detect_timeout)
            finally:
                consumer.close()
            print(f"[bench] detected {sum(1 for f in fixtures if f.get('incident_id'))}/{len(fixtures)}; "
                  f"following responses (timeout {args.response_timeout}s)", flush=True)
            follow(conn, fixtures, args.response_timeout)
            for fx in fixtures:
                row = derive(fx)
                row["repetition"] = rep
                row["_injected"] = fx["injected_at"]
                rows.append(row)
    except Exception as e:
        # keep what was measured; the report says the run was cut short
        print(f"[bench] run stopped early: {type(e).__name__}: {e}", flush=True)
        args.label += "-partial"

    summary = report(args.label, args, rows, started)
    os.makedirs(RESULTS_DIR, exist_ok=True)
    stem = os.path.join(RESULTS_DIR, f"{args.label}-{args.fixtures}-{run_tag}")
    with open(stem + ".json", "w") as f:
        json.dump({"summary": summary, "runs": rows}, f, indent=2, default=str)
    with open(stem + ".md", "w") as f:
        f.write(to_markdown(summary, rows))
    print(to_markdown(summary, rows))
    print(f"[bench] wrote {stem}.json / .md")


if __name__ == "__main__":
    main()
