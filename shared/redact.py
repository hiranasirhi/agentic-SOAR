"""Remove credentials from any text before it is logged, stored or sent out."""

import os
import re

_NAME = re.compile(r"KEY$|PASS$|PASSWORD|TOKEN|SECRET|WEBHOOK|_DSN$")
_SECRETS = sorted({v.strip() for k, v in os.environ.items()
                   if _NAME.search(k) and not k.endswith("_PATH") and len(v.strip()) >= 6},
                  key=len, reverse=True)
_PATTERNS = [
    (re.compile(r"https://hooks\.slack\.com/\S+"), "[slack webhook]"),
    (re.compile(r"(?i)(bearer\s+)\S+"), r"\1[hidden]"),
    (re.compile(r"(?i)((?:password|passwd|api[_-]?key|token|secret)\"?\s*[=:]\s*\"?)[^\s\",}]+"), r"\1[hidden]"),
]


def redact(value) -> str:
    text = str(value)
    for secret in _SECRETS:
        text = text.replace(secret, "[hidden]")
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text
