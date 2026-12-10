"""Shared test setup.

Unit tests need no services. Tests marked `db` need a PostgreSQL server where
they may create and drop a throw-away database: set TEST_POSTGRES_DSN (an
admin connection, e.g. "host=localhost port=5432 user=postgres password=postgres
dbname=postgres"). Without it they are skipped, never run against soar_db.
"""
import os
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# Settings are read when the modules are imported, so set them first.
# Test-only values: nothing here is a real credential.
TEST_ENV = {
    "DASHBOARD_ADMIN_PASSWORD": "test-admin-Passw0rd-long",
    "DASHBOARD_ANALYST_PASSWORD": "test-analyst-Passw0rd-long",
    "DASHBOARD_SESSION_SECRET": "test-session-secret-not-real",
    "DASHBOARD_SIGNUP": "approval",
    "APPROVAL_USERS": "admin,analyst",
    "MFA_REQUIRED_ROLES": "",
    "MFA_ENCRYPTION_KEY": "",
    "AUTH_LOCAL_ENABLED": "true",
    "COOKIE_SECURE": "false",
    "OIDC_ENABLED": "false",
    "THEHIVE_URL": "",
    "THEHIVE_API_KEY": "",
    "SLACK_WEBHOOK_URL": "",
    "REDIS_HOST": "127.0.0.1",
    "REDIS_PORT": "6399",          # nothing listens: Redis calls fail fast
}
for k, v in TEST_ENV.items():
    os.environ[k] = v
os.environ.pop("POSTGRES_DSN", None)

# Dashboard modules (main, auth, ...) must win over the orchestrator's main.py;
# the orchestrator is imported as the package "orchestrator" from services/.
for p in (ROOT / "services" / "verification", ROOT / "services" / "watchdog", ROOT / "services" / "backup",
          ROOT / "services" / "agents", ROOT / "services" / "dashboard_api", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
for p in (ROOT / "services", ROOT / "services" / "orchestrator"):
    if str(p) not in sys.path:
        sys.path.append(str(p))



def _split_sql(text: str) -> list:
    """init.sql split into statements (it has no functions or DO blocks)."""
    out, buf = [], []
    for line in text.splitlines():
        if line.strip().startswith("--"):
            continue
        buf.append(line)
        if line.rstrip().endswith(";"):
            stmt = "\n".join(buf).strip()
            if stmt.strip(";").strip():
                out.append(stmt)
            buf = []
    return out


@pytest.fixture(scope="session")
def database():
    """A new database with the PROTEGO schema; POSTGRES_DSN points at it."""
    admin = os.getenv("TEST_POSTGRES_DSN")
    if not admin:
        pytest.skip("TEST_POSTGRES_DSN not set (database tests skipped)")
    import psycopg2
    name = f"protego_test_{uuid.uuid4().hex[:10]}"
    try:
        conn = psycopg2.connect(admin, connect_timeout=5)
    except psycopg2.OperationalError as e:
        pytest.skip(f"test PostgreSQL unreachable: {e}")
    conn.autocommit = True
    with conn.cursor() as cur:
        cur.execute(f'CREATE DATABASE "{name}"')
    conn.close()
    params = dict(p.split("=", 1) for p in admin.split())
    params["dbname"] = name
    dsn = " ".join(f"{k}={v}" for k, v in params.items())
    db = psycopg2.connect(dsn)
    db.autocommit = True
    with db.cursor() as cur:
        for stmt in _split_sql((ROOT / "database" / "init.sql").read_text(encoding="utf-8")):
            cur.execute(stmt)
        # the schema must also apply twice (migrations are idempotent)
        for stmt in _split_sql((ROOT / "database" / "init.sql").read_text(encoding="utf-8")):
            cur.execute(stmt)
    db.close()
    os.environ["POSTGRES_DSN"] = dsn
    yield dsn
    os.environ.pop("POSTGRES_DSN", None)
    conn = psycopg2.connect(admin)
    conn.autocommit = True
    with conn.cursor() as cur:
        cur.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s", (name,))
        cur.execute(f'DROP DATABASE IF EXISTS "{name}"')
    conn.close()


@pytest.fixture
def sql(database):
    """sql("SELECT ...", params) -> list of dict rows, in the test database."""
    import psycopg2
    import psycopg2.extras

    def run(q, params=()):
        conn = psycopg2.connect(database)
        try:
            with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(q, params)
                return [dict(r) for r in cur.fetchall()] if cur.description else []
        finally:
            conn.close()
    return run
