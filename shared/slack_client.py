"""Slack incoming-webhook client (SLACK_WEBHOOK_URL).

Slack only informs people. Decisions are made in the dashboard.
Alert text is written by attackers, so every value is escaped: it cannot ping
the channel or fake a link.
"""

import requests

from shared import settings
from shared.redact import redact

WEBHOOK = (settings.env("SLACK_WEBHOOK_URL", default="") or "").strip()
DASHBOARD_URL = (settings.env("DASHBOARD_URL", default="http://localhost:8001") or "").strip().rstrip("/")
TIMEOUT = (5, 10)

ICON = {"incident_confirmed": ":rotating_light:", "approval_required": ":raised_hand:",
        "approval_approved": ":white_check_mark:", "approval_rejected": ":no_entry:",
        "approval_expired": ":hourglass:", "response_executed": ":shield:", "response_failed": ":x:",
        "agent_down": ":skull:", "agent_restarted": ":recycle:", "task_requeued": ":repeat:",
        "verification_failed": ":warning:", "retry_limit": ":octagonal_sign:",
        "human_escalation": ":sos:", "workflow_resumed": ":arrows_counterclockwise:"}


def esc(value, limit=600) -> str:
    text = redact("–" if value in (None, "") else value)
    if len(text) > limit:
        text = text[:limit - 1] + "…"
    # Break @here / @channel style words as well as <!here> markup.
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("@", "@​")


def build(event_type: str, title: str, fields: list, text: str = "", links: list = ()) -> dict:
    """fields: [(label, value)], links: [(label, url)]"""
    icon = ICON.get(event_type, ":information_source:")
    blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": f"{icon} *{esc(title, 200)}*"}}]
    for i in range(0, len(fields), 10):
        blocks.append({"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*{esc(k, 60)}*\n{esc(v, 900)}"} for k, v in fields[i:i + 10]]})
    if text:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": esc(text, 2500)}})
    if links:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": "  |  ".join(
            f"<{u}|{esc(n, 60)}>" for n, u in links if str(u).startswith(("http://", "https://"))) or "–"}]})
    return {"text": f"{icon} {esc(title, 200)}", "blocks": blocks, "unfurl_links": False}


def post(message: dict) -> tuple:
    """(outcome, detail). outcome: sent | retry | failed | unconfirmed | skipped.
    `unconfirmed` = Slack may have received it, so it is not sent again."""
    if not WEBHOOK:
        return "skipped", "Slack is not set up"
    try:
        r = requests.post(WEBHOOK, json=message, timeout=TIMEOUT, allow_redirects=False)
    except requests.exceptions.ConnectTimeout:
        return "retry", "connection timed out"
    except requests.exceptions.ReadTimeout:
        return "unconfirmed", "no answer from Slack"
    except requests.exceptions.ConnectionError as e:
        return "retry", f"cannot connect ({type(e).__name__})"
    except requests.exceptions.RequestException as e:
        return "failed", type(e).__name__
    if r.status_code == 200:
        return "sent", ""
    if r.status_code == 429 or r.status_code >= 500:
        return "retry", f"HTTP {r.status_code}"
    return "failed", f"HTTP {r.status_code}: {redact(r.text[:120])}"
