from agents.base_agent import BaseAgent

import requests
import json

from datetime import datetime
from typing import Dict, Any

from langchain_ollama import OllamaLLM
from agents import notification_delivery
from shared import settings, slack_client
from shared import llm_gate, untrusted
from shared import thehive_client as hive
from shared.approvals import run
from dotenv import load_dotenv

from shared.constants import AGENT_NOTIFICATION

load_dotenv()


class NotificationAgent(BaseAgent):

    def __init__(self):
        super().__init__(AGENT_NOTIFICATION)

        # ============================================================
        # LLM Configuration
        # ============================================================

        self.llm = OllamaLLM(
            model=settings.OLLAMA_MODEL,
            base_url=settings.OLLAMA_URL,
            temperature=0,
            client_kwargs={"timeout": settings.OLLAMA_TIMEOUT_SECONDS},
            num_predict=settings.OLLAMA_REPORT_MAX_TOKENS,
            **settings.ollama_options(),
        )

        print(f"[{AGENT_NOTIFICATION}] TheHive: {'configured' if hive.configured() else 'NOT configured'}")
        print(f"[{AGENT_NOTIFICATION}] Slack: {'configured' if slack_client.WEBHOOK else 'NOT configured'}")

    def run(self):
        notification_delivery.start()
        super().run()

    # ================================================================
    # HELPER METHODS
    # ================================================================

    @staticmethod
    def _get_value(data: Any, key: str, default=None):
        """
        Safely retrieve a value from either a dictionary
        or a Pydantic model.
        """

        if data is None:
            return default

        if isinstance(data, dict):
            return data.get(key, default)

        return getattr(data, key, default)

    @staticmethod
    def _normalize_result(result: Any) -> Dict[str, Any]:
        """
        Convert an AgentResult/Pydantic object/dict into a dictionary.
        """

        if result is None:
            return {}

        if isinstance(result, dict):
            return result

        if hasattr(result, "model_dump"):
            return result.model_dump()

        if hasattr(result, "dict"):
            return result.dict()

        return {
            "agent_name": getattr(result, "agent_name", "unknown"),
            "success": getattr(result, "success", False),
            "output": getattr(result, "output", {}),
            "error_message": getattr(
                result,
                "error_message",
                None
            ),
            "timestamp": getattr(
                result,
                "timestamp",
                None
            )
        }

    # ================================================================
    # GET ALL AGENT RESULTS
    # ================================================================

    def get_all_results(self, incident_id: str) -> Dict[str, Any]:
        """
        Fetch all AgentResult objects associated with an incident.

        Expected endpoint:

            GET /incidents/{incident_id}/results
        """

        if not incident_id:
            print(
                f"[{AGENT_NOTIFICATION}] "
                f"No incident_id supplied"
            )
            return {}

        try:
            response = requests.get(
                f"{self.orchestrator_url}/incidents/{incident_id}/results",
                timeout=10
            )

            response.raise_for_status()

            data = response.json()

            # --------------------------------------------------------
            # If orchestrator returns:
            #
            # {
            #     "task_id": {...},
            #     "task_id": {...}
            # }
            # --------------------------------------------------------

            if isinstance(data, dict):
                return {
                    str(task_id): self._normalize_result(result)
                    for task_id, result in data.items()
                }

            # --------------------------------------------------------
            # If orchestrator returns:
            #
            # [
            #     {...},
            #     {...}
            # ]
            # --------------------------------------------------------

            if isinstance(data, list):
                results = {}

                for index, result in enumerate(data):

                    normalized = self._normalize_result(result)

                    task_id = normalized.get(
                        "task_id",
                        f"result-{index}"
                    )

                    results[str(task_id)] = normalized

                return results

            print(
                f"[{AGENT_NOTIFICATION}] "
                f"Unexpected results format"
            )

            return {}

        except requests.RequestException as e:

            print(
                f"[{AGENT_NOTIFICATION}] "
                f"Error getting agent results: {e}"
            )

            return {}

        except Exception as e:

            print(
                f"[{AGENT_NOTIFICATION}] "
                f"Unexpected error getting results: {e}"
            )

            return {}

    # ================================================================
    # LLM REPORT GENERATION
    # ================================================================

    def generate_analyst_report(
        self,
        incident: Dict[str, Any],
        all_results: Dict[str, Any]
    ) -> str:

        prompt = f"""
You are a cybersecurity analyst working for the PROTEGO
agentic SOAR platform.

Write a concise and factual technical incident report.

{untrusted.SYSTEM_RULES}
Incident:
{untrusted.fence(incident, "incident")}

Agent Results:
{untrusted.fence(all_results, "agent_results")}

Include:

1. Executive Summary
2. Attack Timeline
3. Indicators of Compromise
4. Agent Actions Taken
5. Risk Assessment
6. Recommendations

Do not invent evidence.
Only use information present in the incident
and agent results.
"""

        try:

            # incident planning has priority on the GPU (shared/llm_gate.py)
            with llm_gate.background() as waited:
                if waited > 1:
                    print(f"[{AGENT_NOTIFICATION}] report waited {waited:.0f}s for incident planning")
                report = self.llm.invoke(
                    prompt
                )

            return str(report)

        except Exception as e:

            print(
                f"[{AGENT_NOTIFICATION}] "
                f"LLM report generation failed: {e} "
                f"- using template report"
            )

            return self.template_report(
                incident,
                all_results,
                reason=str(e)
            )

    @staticmethod
    def template_report(
        incident: Dict[str, Any],
        all_results: Any,
        reason: str = ""
    ) -> str:
        """Deterministic report used when the LLM is unavailable,
        so every incident still gets an analyst report."""

        def g(key, default="unknown"):
            value = incident.get(key)
            return default if value in (None, "") else value

        lines = [
            f"# Incident {g('incident_id')} - analyst report (template)",
            "",
            "## Executive Summary",
            f"{g('rule_description', 'Security alert')} "
            f"(rule {g('rule_id', 'n/a')}), severity "
            f"{g('composite_severity', g('severity'))}/10, "
            f"MITRE {g('mitre_technique', 'n/a')} "
            f"({g('mitre_tactic', 'n/a')}).",
            "",
            "## Indicators of Compromise",
            f"- Source IP: {g('source_ip')}",
            f"- Destination IP: {g('destination_ip', 'n/a')}",
            f"- Host: {g('hostname')}",
            f"- User: {g('username', 'n/a')}",
            "",
            "## Agent Actions Taken",
        ]

        results = all_results
        if isinstance(results, dict):
            results = list(results.values())

        for r in results or []:
            if not isinstance(r, dict):
                continue
            status = "success" if r.get("success") else "failed"
            err = r.get("error_message")
            lines.append(
                f"- {r.get('agent_name', r.get('agent', '?'))}: {status}"
                + (f" ({err})" if err else "")
            )

        lines += [
            "",
            "## Risk Assessment",
            f"Asset criticality: {g('asset_criticality')}; "
            f"kill-chain stages: "
            f"{', '.join(incident.get('kill_chain_stages') or []) or 'n/a'}.",
            "",
            "## Recommendations",
            "- Review the incident in the dashboard and confirm or "
            "mark it as a false positive.",
        ]

        if reason:
            lines += [
                "",
                f"_LLM report unavailable: {reason}_",
            ]

        return "\n".join(lines)

    # ================================================================
    # EXECUTE TASK
    # ================================================================

    def execute_task(
        self,
        task: Dict[str, Any],
        incident_context: Dict[str, Any]
    ) -> Dict[str, Any]:

        task_id = task.get(
            "task_id",
            "UNKNOWN"
        )

        incident_id = task.get(
            "incident_id",
            incident_context.get(
                "incident_id",
                "UNKNOWN"
            )
        )

        print(
            f"\n[{AGENT_NOTIFICATION}] "
            f"Processing incident {incident_id}"
        )

        # ------------------------------------------------------------
        # Get all agent results
        # ------------------------------------------------------------

        all_results = self.get_all_results(
            incident_id
        )

        print(
            f"[{AGENT_NOTIFICATION}] "
            f"Got {len(all_results)} agent results"
        )

        # ------------------------------------------------------------
        # Generate analyst report
        # ------------------------------------------------------------

        print(
            f"[{AGENT_NOTIFICATION}] "
            f"Generating analyst report..."
        )

        report = self.generate_analyst_report(
            incident_context,
            all_results
        )

        report_success = bool(
            report
            and not report.startswith(
                "Report generation failed:"
            )
        )

        # TheHive and Slack are updated from the outbox (notification_delivery),
        # so an outage there cannot fail or repeat this task.
        try:
            case = run("SELECT case_id, case_number, case_url FROM thehive_cases WHERE incident_id = %s",
                       (incident_id,), one=True) or {}
        except Exception as e:
            print(f"[{AGENT_NOTIFICATION}] case lookup failed: {e}")
            case = {}

        overall_success = report_success

        output = {
            "thehive": case,
            "report_generated": report_success,
            "report_preview": report[:500] if report else "",
            "analyst_report": report or "",
            "agent_results_count": len(all_results)
        }

        error_message = None

        if not overall_success:

            error_message = (
                "The report could not be generated"
            )

        # ------------------------------------------------------------
        # IMPORTANT:
        #
        # This structure matches AgentResult:
        #
        # task_id
        # agent_name
        # success
        # output
        # error_message
        # timestamp
        # ------------------------------------------------------------

        return {
            "task_id": task_id,
            "agent_name": AGENT_NOTIFICATION,
            "success": overall_success,
            "output": output,
            "error_message": error_message,
            "timestamp": datetime.utcnow().isoformat()
        }


# ====================================================================
# MAIN
# ====================================================================

if __name__ == "__main__":

    agent = NotificationAgent()

    agent.run()