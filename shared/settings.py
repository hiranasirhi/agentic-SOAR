"""
shared/settings.py

Single place that resolves configuration from environment variables.

The three original systems each used their own names for the same thing
(KAFKA_BROKER vs KAFKA_SERVERS vs KAFKA_BOOTSTRAP_SERVERS, OLLAMA_URL vs
OLLAMA_BASE_URL, VT_API_KEY vs VIRUSTOTAL_API_KEY, ...). The canonical name
is listed first in every env() call below; the older names are still read
as fallbacks so an existing .env keeps working.

See .env.example for the full list of canonical names.
"""

import json
import os


def env(*names, default=None):
    """Return the first non-empty environment variable among `names`."""
    for name in names:
        value = os.getenv(name)
        if value not in (None, ""):
            return value
    return default


def env_bool(*names, default=False) -> bool:
    value = env(*names)
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def env_int(*names, default=0) -> int:
    value = env(*names)
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


def env_json(*names, default=None):
    value = env(*names)
    if not value:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        print(f"[settings] WARNING: {names[0]} is not valid JSON - ignoring")
        return default


# --- Core infrastructure (docker-compose service names by default) ---------

KAFKA_BOOTSTRAP_SERVERS = env(
    "KAFKA_BOOTSTRAP_SERVERS", "KAFKA_BROKER", "KAFKA_SERVERS",
    default="kafka:29092",
)

REDIS_HOST = env("REDIS_HOST", default="redis")
REDIS_PORT = env_int("REDIS_PORT", default=6379)

POSTGRES_HOST = env("POSTGRES_HOST", default="postgres")
POSTGRES_PORT = env_int("POSTGRES_PORT", default=5432)
POSTGRES_DB = env("POSTGRES_DB", default="soar_db")
POSTGRES_USER = env("POSTGRES_USER", default="soar_user")
POSTGRES_PASSWORD = env("POSTGRES_PASSWORD", default="")


def postgres_dsn() -> str:
    """POSTGRES_DSN if set, otherwise built from the POSTGRES_* parts."""
    dsn = env("POSTGRES_DSN")
    if dsn:
        return dsn
    return (
        f"host={POSTGRES_HOST} port={POSTGRES_PORT} dbname={POSTGRES_DB} "
        f"user={POSTGRES_USER} password={POSTGRES_PASSWORD}"
    )


ORCHESTRATOR_URL = env("ORCHESTRATOR_URL", default="http://orchestrator:8000").rstrip("/")

OLLAMA_URL = env("OLLAMA_URL", "OLLAMA_BASE_URL", default="http://host.docker.internal:11434")
OLLAMA_MODEL = env("OLLAMA_MODEL", default="qwen2.5:14b")
OLLAMA_TIMEOUT_SECONDS = env_int("OLLAMA_TIMEOUT_SECONDS", default=120)
# One context size for every Ollama client (orchestrator, learning,
# notification). Ollama reloads the model when callers ask for different
# sizes, which costs ~10 s each time; 8192 holds every prompt PROTEGO sends.
# 0 = the Ollama server's default.
OLLAMA_NUM_CTX = env_int("OLLAMA_NUM_CTX", default=8192)
OLLAMA_KEEP_ALIVE = env("OLLAMA_KEEP_ALIVE", default="24h")


# Report writers (notification, learning) get an output cap: while one of them
# generates, an incident decision waits for the GPU (shared/llm_gate.py).
OLLAMA_REPORT_MAX_TOKENS = env_int("OLLAMA_REPORT_MAX_TOKENS", default=600)


def ollama_options() -> dict:
    """Keyword arguments shared by every ChatOllama / OllamaLLM client."""
    opts = {"keep_alive": OLLAMA_KEEP_ALIVE}
    if OLLAMA_NUM_CTX > 0:
        opts["num_ctx"] = OLLAMA_NUM_CTX
    return opts

