# agents/triage_agent.py

from agents.base_agent import BaseAgent
from shared import severity
from shared.constants import AGENT_TRIAGE
import requests

class TriageAgent(BaseAgent):

    def __init__(self):
        super().__init__(AGENT_TRIAGE)

    # ============================================
    # SEVERITY CONFIRMATION
    # ============================================

    def confirm_severity(self, incident: dict, fp: dict = None) -> float:
        """
        Confirm severity with the full context (proposal §3.5.2):

            rule severity + asset criticality + privileged account
            + kill-chain stages + anomaly - false-positive history, capped 1-10

        The Detection Engine already computed exactly this as
        composite_severity (shared/severity.py) with its Redis false-positive
        history. Triage starts from those components and adds only what the
        engine could not know: a semantic false-positive match in ChromaDB
        memory, applied only when no discount was applied upstream. (Before,
        triage added asset and privilege a second time on top of the composite,
        which pushed nearly everything to 9-10 and forced an approval.)
        """
        fp = fp if fp is not None else self._check_false_positive(incident)
        comp = incident.get("severity_components") if isinstance(incident.get("severity_components"), dict) else None
        upstream_discount = int(float(incident.get("fp_discount_applied") or (comp or {}).get("fp_discount") or 0))
        memory_discount = severity.FP_DISCOUNT if fp.get("is_false_positive_pattern") and upstream_discount == 0 else 0

        if comp and comp.get("rule_severity") is not None:
            final_score = severity.composite_severity(
                comp.get("rule_severity"), incident.get("asset_criticality"), incident.get("username"),
                incident.get("kill_chain_stages"), incident.get("is_anomaly"),
                upstream_discount + memory_discount)
            basis = "detection components"
        elif incident.get("composite_severity") is not None:
            # composite already holds asset/privilege/stages: only the memory discount is new
            final_score = max(1, min(10, int(round(float(incident["composite_severity"]))) - memory_discount))
            basis = "composite_severity"
        else:
            final_score = severity.composite_severity(
                incident.get("severity") or 5, incident.get("asset_criticality"), incident.get("username"),
                incident.get("kill_chain_stages"), incident.get("is_anomaly"), memory_discount)
            basis = "rule severity"

        print(f"[{AGENT_TRIAGE}] Severity: {final_score} (from {basis}; "
              f"upstream FP discount {upstream_discount}, memory FP discount {memory_discount})")
        self._last_basis = {"basis": basis, "upstream_fp_discount": upstream_discount,
                            "memory_fp_discount": memory_discount}
        return float(final_score)

    @staticmethod
    def _is_multi_stage(incident: dict) -> bool:
        return bool(incident.get("is_multi_stage")) or len(set(incident.get("kill_chain_stages") or [])) >= 2

    def _check_false_positive(self, incident: dict) -> dict:
        """Semantic match against analyst-confirmed false positives (ChromaDB,
        through the Orchestrator). One call per incident."""
        try:
            query = (
                f"{incident.get('rule_description', '')} "
                f"from {incident.get('geo_country', 'unknown')} "
                f"targeting {incident.get('asset_criticality', 'unknown')} asset"
            )
            response = requests.post(
                f"{self.orchestrator_url}/memory/check_false_positive",
                json={"query": query},
                timeout=20
            )
            if response.status_code == 200:
                result = response.json() or {}
                if result.get("is_false_positive_pattern"):
                    print(f"[{AGENT_TRIAGE}] False positive pattern matched "
                          f"(similarity {result.get('similarity')})")
                return result
        except Exception as e:
            print(f"[{AGENT_TRIAGE}] FP check unavailable: {e}")
        return {"is_false_positive_pattern": False, "unavailable": True}

    # kept for callers of the old name
    def _check_false_positive_discount(self, incident: dict) -> float:
        return severity.FP_DISCOUNT if self._check_false_positive(incident).get("is_false_positive_pattern") else 0

    @staticmethod
    def false_positive_probability(incident: dict, fp: dict) -> float:
        """An estimate from evidence, not a constant: the similarity to the
        closest confirmed false positive, raised by the Detection Engine's
        exact-pattern history. None when no evidence was available."""
        upstream = float(incident.get("fp_discount_applied") or 0) > 0
        if fp.get("is_false_positive_pattern") and fp.get("similarity") is not None:
            p = max(0.0, min(1.0, float(fp["similarity"])))
        elif fp.get("closest_similarity") is not None:
            # below the match threshold: weak evidence, kept under 0.4
            p = min(0.4, max(0.0, float(fp["closest_similarity"])) * 0.5)
        else:
            return 0.5 if upstream else None
        if upstream:
            p = max(p, 0.5)
        return round(p, 3)

    # ============================================
    # BLAST RADIUS ESTIMATION
    # ============================================

    def estimate_blast_radius(self, incident: dict) -> dict:
        asset_criticality = str(incident.get("asset_criticality") or "low").lower()
        is_multi_stage = self._is_multi_stage(incident)
        mitre_tactic = str(incident.get("mitre_tactic") or "").lower()

        if "lateral" in mitre_tactic or is_multi_stage:
            return {
                "level": "HIGH",
                "affected_systems_count": 4,
                "description": "Multi-stage attack detected — attacker may have already moved laterally to other systems"
            }
        elif asset_criticality in ["critical", "high"]:
            return {
                "level": "MEDIUM",
                "affected_systems_count": 2,
                "description": f"High-value {asset_criticality} asset targeted — adjacent systems at risk"
            }
        else:
            return {
                "level": "LOW",
                "affected_systems_count": 1,
                "description": "Low criticality asset — blast radius contained to single system"
            }

    # ============================================
    # ESCALATION DECISION
    # ============================================

    def make_escalation_decision(self, confirmed_severity: float) -> str:
        return severity.band(confirmed_severity)

    # ============================================
    # EXECUTE TASK — Called by BaseAgent
    # ============================================

    def execute_task(self, task: dict, incident_context: dict) -> dict:
        """
        Main Triage Agent logic. Called by BaseAgent when a task is received.

        Returns only task_id, success, output - BaseAgent.submit_result()
        fills in agent_name and timestamp automatically, then validates the
        full dict against shared.models.AgentResult before sending it on.
        """
        incident_id = task.get("incident_id", "UNKNOWN")

        print(f"\n[{AGENT_TRIAGE}] Processing incident {incident_id}")
        print(f"[{AGENT_TRIAGE}] Type: {incident_context.get('rule_description', 'Unknown')}")

        fp = self._check_false_positive(incident_context)
        confirmed_severity = self.confirm_severity(incident_context, fp)
        blast_radius = self.estimate_blast_radius(incident_context)
        fp_probability = self.false_positive_probability(incident_context, fp)

        escalation = self.make_escalation_decision(confirmed_severity)

        print(f"[{AGENT_TRIAGE}] Results:")
        print(f"  Confirmed Severity: {confirmed_severity}")
        print(f"  FP Probability: {fp_probability}")
        print(f"  Blast Radius: {blast_radius['level']} ({blast_radius['affected_systems_count']} systems)")
        print(f"  Escalation: {escalation}")

        return {
            "task_id": task.get("task_id"),
            "success": True,
            "output": {
                "confirmed_severity": confirmed_severity,
                "false_positive_probability": fp_probability,
                "blast_radius": blast_radius["level"],
                "affected_systems_count": blast_radius["affected_systems_count"],
                "blast_radius_description": blast_radius["description"],
                "escalation_decision": escalation,
                "severity_basis": getattr(self, "_last_basis", {}),
                "false_positive_match": {k: fp.get(k) for k in ("is_false_positive_pattern", "similarity",
                                                                "closest_similarity", "matched_incident_id",
                                                                "reason") if k in fp},
                "reasoning": (
                    f"Severity confirmed at {confirmed_severity} "
                    f"(base: {incident_context.get('severity')}, "
                    f"asset: {incident_context.get('asset_criticality')}, "
                    f"multi-stage: {self._is_multi_stage(incident_context)}). "
                    f"Blast radius {blast_radius['level']}. "
                    f"Decision: {escalation}."
                )
            }
        }


# Run triage agent
if __name__ == "__main__":
    agent = TriageAgent()
    agent.run()