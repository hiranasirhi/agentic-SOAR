# agents/learning_agent.py

import json
import os
import time
import threading

import psycopg2
import psycopg2.extras
import redis
import requests

from datetime import datetime, timezone

from concurrent.futures import ThreadPoolExecutor

from langchain_ollama import OllamaLLM
from dotenv import load_dotenv

from shared import settings
from shared import llm_gate, untrusted
from shared.notifications import emit
from shared.learning_log import record as log_learning, timer

from shared.constants import (
    AGENT_LEARNING,
    REDIS_AGENT_HEARTBEAT,
    AGENT_HEARTBEAT_INTERVAL,
    AGENT_HEARTBEAT_TTL,
)

from agents.rule_tuning import on_incident_closed_as_false_positive


load_dotenv()

VERIFICATION_WAIT_TIMEOUT = int(
    os.getenv("VERIFICATION_WAIT_TIMEOUT_SECONDS", "300")
)
VERIFICATION_POLL_INTERVAL = int(
    os.getenv("VERIFICATION_POLL_INTERVAL_SECONDS", "10")
)

# Sentinel used in ChromaDB metadata for "MTTR not applicable" (no
# expected_state rows, or none ever verified OK). ChromaDB metadata
# cannot hold a bare null, so 0 was previously used by mistake - 0
# reads as "resolved instantly", which is wrong for a failed/никогда
# verified action. -1 is unambiguous and easy to filter out in any
# downstream MTTR aggregation (WHERE resolution_time_minutes >= 0).
MTTR_NOT_APPLICABLE = -1


class LearningAgent:
    """
    Learning Agent - reads directly from Postgres instead of polling
    the Orchestrator over HTTP. Not part of any TaskPlan; runs its
    own 30-second sweep. See class docstring in prior version for
    full schema notes - unchanged here except where noted below.
    """

    def __init__(self):

        self.agent_name = AGENT_LEARNING

        self.orchestrator_url = settings.ORCHESTRATOR_URL

        self.redis_client = redis.Redis(
            host=settings.REDIS_HOST,
            port=settings.REDIS_PORT,
            decode_responses=True
        )

        self.postgres_dsn = settings.postgres_dsn()

        self.llm = OllamaLLM(
            model=settings.OLLAMA_MODEL,
            base_url=settings.OLLAMA_URL,
            temperature=0,
            client_kwargs={"timeout": settings.OLLAMA_TIMEOUT_SECONDS},
            num_predict=settings.OLLAMA_REPORT_MAX_TOKENS,
            **settings.ollama_options(),
        )

        # Each incident may wait up to VERIFICATION_WAIT_TIMEOUT for its
        # first verification, so incidents are learned in parallel.
        self.pool = ThreadPoolExecutor(max_workers=settings.env_int("LEARNING_WORKERS", default=4))
        self.in_flight = set()
        self.in_flight_lock = threading.Lock()

        self.running = False

        print(
            "[learning] Initialized — reading closed incidents "
            "directly from Postgres (status='closed' AND "
            "learned_at IS NULL)"
        )

    # ============================================================
    # HEARTBEAT
    # ============================================================

    def _publish_heartbeat(self):

        heartbeat_key = REDIS_AGENT_HEARTBEAT.format(
            name=self.agent_name
        )

        while self.running:
            try:
                self.redis_client.setex(
                    heartbeat_key,
                    AGENT_HEARTBEAT_TTL,
                    "alive"
                )
            except Exception as e:
                print(f"[learning] Heartbeat error: {e}")

            time.sleep(AGENT_HEARTBEAT_INTERVAL)

    # ============================================================
    # POSTGRES HELPERS
    # ============================================================

    def _pg_connect(self):
        return psycopg2.connect(self.postgres_dsn)

    def get_closed_unlearned_incidents(self) -> list:
        conn = self._pg_connect()
        try:
            with conn.cursor(
                cursor_factory=psycopg2.extras.RealDictCursor
            ) as cur:
                cur.execute(
                    """
                    SELECT *
                    FROM incidents
                    WHERE status = 'closed'
                      AND learned_at IS NULL
                    """
                )
                return cur.fetchall()
        finally:
            conn.close()

    def get_agent_actions(self, incident_id: str) -> list:
        conn = self._pg_connect()
        try:
            with conn.cursor(
                cursor_factory=psycopg2.extras.RealDictCursor
            ) as cur:
                cur.execute(
                    """
                    SELECT agent_name, action, success, output,
                           error_message, executed_at
                    FROM agent_actions
                    WHERE incident_id = %s
                    ORDER BY executed_at
                    """,
                    (incident_id,)
                )
                return cur.fetchall()
        finally:
            conn.close()

    def wait_for_first_verification(self, incident_id: str):
        """Unchanged from prior version - see original docstring."""

        conn = self._pg_connect()
        try:
            with conn.cursor(
                cursor_factory=psycopg2.extras.RealDictCursor
            ) as cur:
                cur.execute(
                    "SELECT COUNT(*) AS n FROM expected_state "
                    "WHERE incident_id = %s",
                    (incident_id,)
                )
                if cur.fetchone()["n"] == 0:
                    return None, None
        finally:
            conn.close()

        waited = 0

        while waited < VERIFICATION_WAIT_TIMEOUT:

            conn = self._pg_connect()
            try:
                with conn.cursor(
                    cursor_factory=psycopg2.extras.RealDictCursor
                ) as cur:
                    cur.execute(
                        """
                        SELECT MIN(first_ok_at) AS first_ok_at
                        FROM expected_state
                        WHERE incident_id = %s AND first_ok_at IS NOT NULL
                        """,
                        (incident_id,)
                    )
                    row = cur.fetchone()
                    if row and row["first_ok_at"]:
                        return row["first_ok_at"], True
            finally:
                conn.close()

            time.sleep(VERIFICATION_POLL_INTERVAL)
            waited += VERIFICATION_POLL_INTERVAL

        conn = self._pg_connect()
        try:
            with conn.cursor(
                cursor_factory=psycopg2.extras.RealDictCursor
            ) as cur:
                cur.execute(
                    """
                    SELECT MIN(first_verified_at) AS first_verified_at
                    FROM expected_state
                    WHERE incident_id = %s
                      AND first_verified_at IS NOT NULL
                    """,
                    (incident_id,)
                )
                row = cur.fetchone()
                if row and row["first_verified_at"]:
                    return row["first_verified_at"], False
        finally:
            conn.close()

        return None, None

    def _mark_learned(self, incident_id: str, false_positive: bool):
        conn = self._pg_connect()
        try:
            with conn, conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE incidents
                    SET status = 'learned',
                        learned_at = NOW(),
                        false_positive = %s
                    WHERE incident_id = %s
                    """,
                    (false_positive, incident_id)
                )
        finally:
            conn.close()

    # ============================================================
    # METRICS (MTTD / MTTR) - read by the dashboard and evaluation harness
    # ============================================================

    def _archived_plan(self, incident_id: str) -> dict:
        raw = (self.redis_client.get(f"taskplan_archive:{incident_id}")
               or self.redis_client.get(f"taskplan:{incident_id}"))
        try:
            return json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return {}

    @staticmethod
    def _parse_ts(value):
        if value is None:
            return None
        if isinstance(value, datetime):
            # aware (TIMESTAMPTZ columns) -> naive UTC, so it subtracts from naive ones
            return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value
        try:
            ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            return ts.astimezone(timezone.utc).replace(tzinfo=None) if ts.tzinfo else ts
        except ValueError:
            return None

    def _record_metrics(self, incident: dict, enriched: dict, agent_actions: list,
                        first_ok_at, false_positive: bool):
        """
        Metric definitions (proposal §3.9 and the evaluation section, unchanged):
        attack_start_time      the alert's own timestamp (normalizer `timestamp`)
        detection_time         when the Detection Engine published the incident
                               to the `incidents` topic (incident creation)
        response_start_time    first Response/Containment action (else first action)
        response_complete_time the FIRST expected_state check the Verification
                               service confirmed in the real environment
                               (first_ok_at). Nothing else counts: not the LLM
                               finishing, not an agent reporting success.
        MTTD = detection - attack start
        MTTR = verified - detection; NULL when nothing was verified
               (mttr_verified FALSE). Incidents that needed no environment change
               get closure_seconds (closed - detection) instead, a separate
               number that is never mixed into MTTR.
        All timestamps are naive UTC (containers + Postgres run in UTC).
        """
        incident_id = incident["incident_id"]
        detection = self._parse_ts(incident.get("detected_at")) or self._parse_ts(incident.get("created_at"))
        attack_start = self._parse_ts(enriched.get("timestamp")) or detection

        response_rows = [a for a in agent_actions if a.get("agent_name") in ("response", "containment")]
        first_rows = response_rows or agent_actions
        response_start = first_rows[0].get("executed_at") if first_rows else None
        verified_at = self._parse_ts(first_ok_at) if first_ok_at else None
        closed_at = self._parse_ts(incident.get("closed_at")) or (
            self._parse_ts(agent_actions[-1].get("executed_at")) if agent_actions else None)

        mttd = max(0.0, (detection - attack_start).total_seconds()) if detection and attack_start else None
        mttr = (max(0.0, (verified_at - detection).total_seconds())
                if verified_at and detection else None)
        closure = (max(0.0, (closed_at - detection).total_seconds())
                   if closed_at and detection else None)

        plan = self._archived_plan(incident_id)
        planner, approval_wait = self._planner_and_approval_wait(incident_id)
        severity_value = incident.get("severity")
        try:
            conn = self._pg_connect()
            try:
                with conn, conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO metrics (incident_id, attack_start_time, detection_time,
                            response_start_time, response_complete_time, mttd_seconds,
                            mttr_seconds, false_positive, agent_sequence, llm_reasoning,
                            mttr_verified, closure_seconds, severity, planner, approval_wait_seconds)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (incident_id) DO UPDATE SET
                            attack_start_time = EXCLUDED.attack_start_time,
                            detection_time = EXCLUDED.detection_time,
                            response_start_time = EXCLUDED.response_start_time,
                            response_complete_time = EXCLUDED.response_complete_time,
                            mttd_seconds = EXCLUDED.mttd_seconds,
                            mttr_seconds = EXCLUDED.mttr_seconds,
                            false_positive = EXCLUDED.false_positive,
                            agent_sequence = EXCLUDED.agent_sequence,
                            llm_reasoning = EXCLUDED.llm_reasoning,
                            mttr_verified = EXCLUDED.mttr_verified,
                            closure_seconds = EXCLUDED.closure_seconds,
                            severity = EXCLUDED.severity,
                            planner = EXCLUDED.planner,
                            approval_wait_seconds = EXCLUDED.approval_wait_seconds,
                            recorded_at = NOW()
                        """,
                        (incident_id, attack_start, detection, response_start, verified_at,
                         mttd, mttr, false_positive, plan.get("agent_sequence") or None,
                         plan.get("reasoning_summary"), mttr is not None, closure,
                         severity_value, planner, approval_wait),
                    )
            finally:
                conn.close()
            print(f"[learning] metrics {incident_id}: MTTD={mttd}s MTTR={mttr}s "
                  f"(verified={mttr is not None}) closure={closure}s FP={false_positive}")
            log_learning("metrics_recorded", "ok", incident_id,
                         "Time to detect and time to respond saved to the metrics table",
                         mttd_seconds=mttd, mttr_seconds=mttr, mttr_verified=mttr is not None,
                         closure_seconds=closure, false_positive=false_positive)
            emit(f"learned:{incident_id}", "incident_learned", "Metrics recorded",
                 [("Time to detect (s)", mttd),
                  ("Time to respond, verified (s)", mttr if mttr is not None else "not verified"),
                  ("Time to close (s)", closure), ("False alarm", false_positive)],
                 incident_id=incident_id, slack=False)
        except Exception as e:
            print(f"[learning] Could not write metrics for {incident_id}: {e}")
            log_learning("metrics_recorded", "failed", incident_id, f"{type(e).__name__}: {e}")

    def _planner_and_approval_wait(self, incident_id: str):
        """Which planner made the plan, and how long an analyst approval took
        (part of MTTR for severity 9-10, reported separately)."""
        planner = wait = None
        try:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT planner FROM decision_logs WHERE incident_id = %s "
                                "ORDER BY id LIMIT 1", (incident_id,))
                    r = cur.fetchone()
                    planner = r[0] if r else None
                    cur.execute("SELECT EXTRACT(EPOCH FROM (MAX(decided_at) - MIN(created_at))) "
                                "FROM approval_requests WHERE incident_id = %s AND decided_at IS NOT NULL",
                                (incident_id,))
                    r = cur.fetchone()
                    wait = float(r[0]) if r and r[0] is not None else None
            finally:
                conn.close()
        except Exception as e:
            print(f"[learning] planner/approval lookup failed for {incident_id}: {e}")
        return planner, wait

    # ============================================================
    # PERSIST POSTMORTEM (NEW)
    # ============================================================

    def _persist_postmortem(self, incident_id: str, report: str):
        """
        Writes the post-mortem into Postgres so it survives beyond
        Redis's TTL and is queryable independently of the incident
        row. Redis cache (below, unchanged) stays as a fast-access
        copy for the Dashboard.
        """
        try:
            conn = self._pg_connect()
            try:
                with conn, conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO postmortems (incident_id, report)
                        VALUES (%s, %s)
                        ON CONFLICT (incident_id) DO UPDATE SET
                            report = EXCLUDED.report,
                            created_at = NOW()
                        """,
                        (incident_id, report)
                    )
                print(f"[learning] Postmortem persisted to Postgres for {incident_id}")
            finally:
                conn.close()
        except Exception as e:
            print(f"[learning] Could not persist postmortem to Postgres: {e}")

    # ============================================================
    # PERSIST RULE RECOMMENDATIONS (NEW)
    # ============================================================

    def _persist_rule_recommendations(self, incident: dict, recommendations: list):
        """
        generate_rule_recommendations() previously only wrote to
        Redis (30-day TTL). Per the proposal, rule-tuning recs should
        surface fallback-plan usage and high-FP-probability cases for
        analyst review regardless of whether the incident was
        ultimately confirmed as a false positive - update_rule_tuning()
        only covers the FP-confirmed case, so this covers the rest.
        """
        if not recommendations:
            return

        try:
            conn = self._pg_connect()
            try:
                with conn, conn.cursor() as cur:
                    for rec in recommendations:
                        rule_id = (
                            rec.get("rule_id")
                            or incident.get("mitre_technique")
                            or incident.get("incident_id")
                        )
                        cur.execute(
                            """
                            INSERT INTO rule_tuning
                                (rule_id, recommendation, incident_count)
                            VALUES (%s, %s, 1)
                            """,
                            (rule_id, rec.get("message", ""))
                        )
                print(
                    f"[learning] {len(recommendations)} recommendation(s) "
                    f"persisted to Postgres rule_tuning"
                )
            finally:
                conn.close()
        except Exception as e:
            print(f"[learning] Could not persist recommendations to Postgres: {e}")

    # ============================================================
    # ENRICH INCIDENT WITH raw_event FALLBACK FIELDS
    # ============================================================

    def _enrich_incident(self, incident: dict) -> dict:
        raw_event = incident.get("raw_event") or {}
        return {**raw_event, **incident}

    # ============================================================
    # BUILD BEHAVIORAL TIMELINE (rewritten - full narrative)
    # ============================================================

    def build_behavioral_timeline(
        self,
        incident: dict,
        agent_actions: list
    ) -> str:
        """
        Rewritten to produce a narrative closer in style to
        seed_chromadb.py's synthetic incidents, rather than
        concatenated field values. MITRE technique/tactic are named
        explicitly, since build_chromadb_query() in react_engine.py
        builds future search queries around those exact terms - a
        document that never mentions them will retrieve poorly even
        for a genuinely similar future incident.
        """

        parts = []

        rule_desc = incident.get("rule_description", "an unspecified alert")
        source_ip = incident.get("source_ip", "an unknown source IP")
        asset = incident.get("asset_criticality", "unknown")
        hostname = incident.get("hostname", "an unspecified host")
        username = incident.get("username")
        mitre_technique = incident.get("mitre_technique", "")
        mitre_tactic = incident.get("mitre_tactic", "")

        mitre_clause = ""
        if mitre_technique or mitre_tactic:
            mitre_clause = (
                f" (MITRE technique {mitre_technique or 'unknown'}, "
                f"tactic {mitre_tactic or 'unknown'})"
            )

        opening = (
            f"Source IP {source_ip} triggered '{rule_desc}'{mitre_clause} "
            f"on host {hostname}, a {asset} criticality asset."
        )
        if username:
            opening += f" Associated user account: {username}."

        parts.append(opening)

        for row in agent_actions:

            agent_name = row.get("agent_name", "")
            output = row.get("output") or {}
            success = row.get("success", False)
            error_message = row.get("error_message")

            if agent_name == "triage":
                confirmed_sev = output.get("confirmed_severity", "unknown")
                escalation = output.get("escalation_decision", "unknown")
                fp_prob = output.get("false_positive_probability")
                sentence = (
                    f"Triage confirmed severity {confirmed_sev} and "
                    f"escalated with decision '{escalation}'."
                )
                if fp_prob is not None:
                    sentence += f" False-positive probability estimated at {fp_prob:.0%}."
                parts.append(sentence)

            elif agent_name == "investigation":
                timeline = output.get("threat_timeline", [])
                ti_confidence = output.get("ti_confidence", 0)
                verdict = output.get("ioc_reputation", {}).get("overall_verdict", "")

                sentence = f"Investigation returned a threat-intelligence confidence of {ti_confidence}"
                if verdict:
                    sentence += f", verdict: {verdict}"
                sentence += "."
                if timeline:
                    sentence += (
                        f" Reconstructed timeline spans {len(timeline)} event(s), "
                        f"from {timeline[0].get('timestamp', 'T+0')} to "
                        f"'{timeline[-1].get('event_type', 'an unspecified event')}'."
                    )
                if output.get("lateral_movement_detected", False):
                    affected = output.get("affected_assets", [])
                    sentence += (
                        f" Lateral movement was detected, affecting "
                        f"{len(affected)} additional system(s)."
                    )
                parts.append(sentence)

            elif agent_name in ("response", "containment"):
                actions = output.get("actions_taken", [])
                containment_results = output.get("containment_results", [])
                action_desc = ", ".join(
                    a.get("action", "unknown") for a in actions if isinstance(a, dict)
                ) or ("network containment" if containment_results else "an action")

                if success:
                    parts.append(
                        f"{agent_name.capitalize()} successfully executed {action_desc}."
                    )
                else:
                    # This is the gap the thin version had - WHY it failed,
                    # not just that it did.
                    reason = (
                        error_message
                        or output.get("failure_reason")
                        or "no failure reason was recorded"
                    )
                    parts.append(
                        f"{agent_name.capitalize()} attempted {action_desc} but FAILED. "
                        f"Reason: {reason}."
                    )

            elif agent_name == "notification":
                thehive = output.get("thehive") or {}
                case_id = output.get("thehive_case_id") or thehive.get("case_number") or thehive.get("case_id")
                if case_id:
                    parts.append(f"A TheHive case ({case_id}) was created and the SOC team notified.")

        return " ".join(parts)

    # ============================================================
    # DETERMINE OUTCOME (rewritten - distinguishes failed response)
    # ============================================================

    def determine_outcome(self, agent_actions: list) -> str:

        response_rows = [
            row for row in agent_actions
            if row.get("agent_name") in ("response", "containment")
        ]

        if any(row.get("success", False) for row in response_rows):
            return "CONTAINED"

        if response_rows:
            # An action was attempted but none succeeded - distinct
            # from "nothing was attempted at all". Previously this
            # fell through to INVESTIGATED_NO_ACTION, which misrepresents
            # what actually happened (e.g. your containment-failed example).
            return "RESPONSE_FAILED"

        if agent_actions:
            return "INVESTIGATED_NO_ACTION"

        return "UNKNOWN"

    def determine_false_positive(self, agent_actions: list, incident: dict = None) -> bool:
        # Analyst verdict from the dashboard ("mark as false positive") wins
        if incident and incident.get("false_positive"):
            return True
        return any(
            row.get("agent_name") == "triage"
            and ((row.get("output") or {}).get(
                "false_positive_probability") or 0) > 0.7
            for row in agent_actions
        )

    # ============================================================
    # COMPUTE RESOLUTION TIME
    # ============================================================

    def compute_resolution_minutes(self, created_at, first_ok_at) -> int:
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        if first_ok_at.tzinfo is None:
            first_ok_at = first_ok_at.replace(tzinfo=timezone.utc)

        return max(
            0,
            int((first_ok_at - created_at).total_seconds() / 60)
        )

    # ============================================================
    # STORE INCIDENT IN CHROMADB
    # ============================================================

    def store_in_chromadb(
        self,
        incident_id: str,
        behavioral_timeline: str,
        outcome: str,
        resolution_minutes,
        false_positive: bool
    ) -> bool:

        try:
            response = requests.post(
                f"{self.orchestrator_url}/memory/store_incident",
                json={
                    "incident_id": incident_id,
                    "behavioral_timeline": behavioral_timeline,
                    "outcome": outcome,
                    "resolution_time_minutes": resolution_minutes,
                    "false_positive": false_positive
                },
                timeout=15
            )
            response.raise_for_status()
            success = response.json().get("success", False)

            print(
                f"[learning] Stored in ChromaDB: {success} "
                f"(false_positive={false_positive}, "
                f"resolution_minutes={resolution_minutes})"
            )
            return success

        except Exception as e:
            print(f"[learning] ChromaDB store error: {e}")
            log_learning("embedding_indexed", "failed", incident_id,
                         f"Could not reach the orchestrator's memory service: {type(e).__name__}")
            return False

    # ============================================================
    # RULE TUNING (false-positive-specific, Postgres-backed)
    # ============================================================

    def update_rule_tuning(self, incident: dict, false_positive: bool):

        if not false_positive:
            return None

        raw_event = incident.get("raw_event") or {}
        rule_tuning_incident = {
            **incident,
            "rule_id": raw_event.get("rule_id"),
        }

        try:
            conn = self._pg_connect()
            try:
                on_incident_closed_as_false_positive(
                    conn, rule_tuning_incident
                )
            finally:
                conn.close()
            return True
        except Exception as e:
            print(f"[learning] Rule-tuning update failed: {e}")
            return str(e)

    # ============================================================
    # GENERATE POSTMORTEM
    # ============================================================

    def generate_postmortem(self, incident: dict, agent_actions: list) -> str:

        prompt = f"""
Generate a brief post-mortem report for this security incident.

{untrusted.SYSTEM_RULES}
Incident:
{untrusted.fence(incident, "incident")}

Agent actions:
{untrusted.fence(agent_actions, "agent_actions")}

Include:
1. What happened (2-3 sentences)
2. What worked well
3. What could be improved
4. Recommendations to prevent recurrence

Keep it under 300 words.
"""

        try:
            # incident planning has priority on the GPU (shared/llm_gate.py)
            with llm_gate.background() as waited:
                if waited > 1:
                    print(f"[learning] post-mortem waited {waited:.0f}s for incident planning to finish")
                return self.llm.invoke(prompt)
        except Exception as e:
            print(f"[learning] Post-mortem generation raised: {e}")
            return f"Post-mortem generation failed: {e}"

    # ============================================================
    # GENERATE RULE RECOMMENDATIONS
    # ============================================================

    def generate_rule_recommendations(
        self,
        incident: dict,
        agent_actions: list
    ) -> list:

        recommendations = []
        incident_id = incident.get("incident_id")

        # The orchestrator moves finished plans to taskplan_archive:{id}
        plan_data = (self.redis_client.get(f"taskplan_archive:{incident_id}")
                     or self.redis_client.get(f"taskplan:{incident_id}"))

        if plan_data:
            try:
                plan = json.loads(plan_data)
                reasoning = plan.get("reasoning_summary", "")

                if "Fallback" in reasoning or "SAFETY NET" in reasoning:
                    recommendations.append({
                        "type": "llm_reliability",
                        "message": (
                            "Fallback plan or safety-net enforcement "
                            "was used — LLM may need prompt refinement"
                        ),
                        "incident_id": incident_id
                    })
            except json.JSONDecodeError:
                print("[learning] Invalid task plan JSON")

        for row in agent_actions:

            if row.get("agent_name") != "triage":
                continue

            fp_prob = (row.get("output") or {}).get(
                "false_positive_probability") or 0

            if fp_prob > 0.5:
                recommendations.append({
                    "type": "false_positive_risk",
                    "message": (
                        f"High FP probability ({fp_prob}) detected. "
                        f"Consider tuning rule "
                        f"{incident.get('mitre_technique')}"
                    ),
                    "rule_id": incident.get("mitre_technique")
                })

        return recommendations

    # ============================================================
    # PROCESS CLOSED INCIDENT
    # ============================================================

    def process_closed_incident(self, incident: dict) -> bool:

        incident_id = incident["incident_id"]

        print(f"\n[learning] Processing closed incident: {incident_id}")
        started = time.monotonic()

        with timer() as t:
            enriched_incident = self._enrich_incident(incident)
            agent_actions = self.get_agent_actions(incident_id)
        log_learning("ingested", "ok", incident_id,
                     f"Closed incident read from PostgreSQL with {len(agent_actions)} agent result(s)",
                     t.ms, severity=incident.get("severity"),
                     rule=incident.get("rule_description"), agent_results=len(agent_actions))

        with timer() as t:
            behavioral_timeline = self.build_behavioral_timeline(
                enriched_incident, agent_actions
            )
            outcome = self.determine_outcome(agent_actions)
            false_positive = self.determine_false_positive(agent_actions, incident)
        print(f"[learning] Timeline: {behavioral_timeline[:150]}...")
        features = [k for k in ("source_ip", "hostname", "username", "mitre_technique", "mitre_tactic",
                                "rule_id", "kill_chain_stages", "geo_country", "asset_criticality")
                    if enriched_incident.get(k)]
        log_learning("features_extracted", "ok", incident_id,
                     f"Behavioural timeline built ({len(behavioral_timeline)} characters), "
                     f"outcome {outcome}, false alarm: {'yes' if false_positive else 'no'}",
                     t.ms, features=features, outcome=outcome, false_positive=false_positive,
                     timeline_preview=behavioral_timeline[:300])

        tuned = self.update_rule_tuning(incident, false_positive)
        if tuned is not None:
            log_learning("rule_tuning", "ok" if tuned is True else "failed", incident_id,
                         "False-alarm count updated for the rule" if tuned is True else f"Rule tuning failed: {tuned}")

        with timer() as t:
            first_ts, was_ok = self.wait_for_first_verification(incident_id)

        if first_ts is None:
            resolution_minutes = None
            print(
                f"[learning] No verification result for {incident_id} - "
                f"MTTR stored as not applicable"
            )
            log_learning("verification_wait", "skipped", incident_id,
                         "No verified change to wait for; resolution time not applicable", t.ms)
        else:
            resolution_minutes = self.compute_resolution_minutes(
                incident["created_at"], first_ts
            )
            print(
                f"[learning] MTTR={resolution_minutes}min "
                f"(first_{'ok' if was_ok else 'verified'}_at={first_ts})"
            )
            log_learning("verification_wait", "ok" if was_ok else "failed", incident_id,
                         f"Resolution time {resolution_minutes} min "
                         f"({'first check passed' if was_ok else 'checked, but never confirmed in place'})",
                         t.ms, resolution_minutes=resolution_minutes, verified_ok=was_ok)

        self._record_metrics(incident, enriched_incident, agent_actions,
                             first_ts if was_ok else None, false_positive)

        # FIX: -1 sentinel instead of 0. ChromaDB metadata can't hold
        # null, but 0 misleadingly reads as "resolved instantly".
        resolution_minutes_for_storage = (
            MTTR_NOT_APPLICABLE if resolution_minutes is None else resolution_minutes
        )

        stored = self.store_in_chromadb(
            incident_id,
            behavioral_timeline,
            outcome,
            resolution_minutes_for_storage,
            false_positive
        )

        if not stored:
            print(
                f"[learning] ChromaDB storage FAILED for {incident_id} - "
                f"incident remains CLOSED (not marked learned) and will "
                f"be retried on the next polling cycle"
            )
            log_learning("failed", "failed", incident_id,
                         "Knowledge could not be stored in ChromaDB; the incident stays closed "
                         "and is retried on the next cycle",
                         round((time.monotonic() - started) * 1000))
            return False

        print("[learning] Generating post-mortem report...")
        with timer() as t:
            postmortem = self.generate_postmortem(enriched_incident, agent_actions)
        pm_failed = str(postmortem).startswith("Post-mortem generation failed")
        log_learning("postmortem_generated", "failed" if pm_failed else "ok", incident_id,
                     str(postmortem)[:200] if pm_failed else f"Post-mortem written by the LLM ({len(str(postmortem))} characters)",
                     t.ms, model=settings.OLLAMA_MODEL)

        self.redis_client.setex(
            f"postmortem:{incident_id}", 86400 * 7, postmortem
        )
        # FIX: also persist durably to Postgres, not just a 7-day Redis cache.
        self._persist_postmortem(incident_id, postmortem)

        recommendations = self.generate_rule_recommendations(
            enriched_incident, agent_actions
        )

        if recommendations:
            self.redis_client.setex(
                f"recommendations:{incident_id}",
                86400 * 30,
                json.dumps(recommendations)
            )
            print(f"[learning] {len(recommendations)} recommendations cached in Redis")

        # FIX: persist to Postgres rule_tuning regardless of false_positive
        # status - previously only update_rule_tuning() (FP-only) wrote here.
        self._persist_rule_recommendations(enriched_incident, recommendations)
        log_learning("recommendations", "ok", incident_id,
                     f"{len(recommendations)} rule-tuning suggestion(s)" if recommendations
                     else "No rule-tuning suggestion needed",
                     count=len(recommendations), types=[r.get("type") for r in recommendations])

        self._mark_learned(incident_id, false_positive)
        log_learning("learned", "ok", incident_id, "Incident marked as learned",
                     round((time.monotonic() - started) * 1000), false_positive=false_positive)

        print(f"[learning] Learning complete for {incident_id}")

        return True

    def _process_safely(self, incident: dict):
        try:
            self.process_closed_incident(incident)
        except Exception as e:
            print(f"[learning] Error processing {incident.get('incident_id')}: {e}")
            log_learning("failed", "failed", incident.get("incident_id"), f"{type(e).__name__}: {e}")
        finally:
            with self.in_flight_lock:
                self.in_flight.discard(incident["incident_id"])

    # ============================================================
    # RUN
    # ============================================================

    def run(self):

        self.running = True

        threading.Thread(
            target=self._publish_heartbeat,
            daemon=True,
            name="learning-heartbeat"
        ).start()

        print("[learning] Started — polling Postgres for closed incidents")

        while self.running:

            try:
                for incident in self.get_closed_unlearned_incidents():
                    incident_id = incident["incident_id"]
                    with self.in_flight_lock:
                        if incident_id in self.in_flight:
                            continue
                        self.in_flight.add(incident_id)
                    self.pool.submit(self._process_safely, incident)

            except KeyboardInterrupt:
                print("\n[learning] Stopping...")
                self.running = False
                break

            except Exception as e:
                print(f"[learning] Error: {e}")

            time.sleep(settings.env_int("LEARNING_POLL_SECONDS", default=15))

        print("[learning] Stopped")


if __name__ == "__main__":
    agent = LearningAgent()
    agent.run()