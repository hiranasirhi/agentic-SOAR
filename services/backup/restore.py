"""Restore a PROTEGO PostgreSQL backup.

Safe by default: the dump is restored into a NEW database and checked there.
Production is only replaced when you ask for it explicitly, and even then the
current database is kept (renamed), never dropped.

  # 1. check a set (hashes + pg_restore --list)
  python restore.py verify protego-20261210T023000Z

  # 2. restore into an isolated database (default name soar_db_restore_<time>)
  python restore.py postgres protego-20261210T023000Z [--target-db NAME]

  # 3. make the restored database the live one (stop PROTEGO's services first)
  python restore.py promote soar_db_restore_<time> --confirm "REPLACE soar_db"
     -> soar_db is renamed soar_db_pre_restore_<time>, the restored one becomes soar_db

  # optional cleanup of a test restore
  python restore.py drop soar_db_restore_<time> --confirm "DROP soar_db_restore_<time>"

ChromaDB is restored with the orchestrator image (see docs/BACKUP_AND_RESTORE.md):
  cd /app/orchestrator && python chroma_backup.py restore <set>/chroma.ndjson.gz <empty dir>
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone

from backup import BACKUP_DIR, DB, TABLES, log, row_counts, sh, sha256

NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def load_set(name: str):
    d = BACKUP_DIR / name
    m = d / "manifest.json"
    if not (d.is_dir() and m.exists()) or "/" in name or ".." in name:
        raise SystemExit(f"no backup set {name!r} in {BACKUP_DIR}")
    return d, json.loads(m.read_text())


def verify(name: str) -> dict:
    d, m = load_set(name)
    bad = [f for f, info in m["files"].items() if sha256(d / f) != info["sha256"]]
    if bad:
        raise SystemExit(f"checksum mismatch for {bad}: the set is damaged")
    sh(["pg_restore", "--list", str(d / "postgres.dump")])
    if (d / "chroma.ndjson.gz").exists():
        import chroma_backup
        info = chroma_backup.summarise(d / "chroma.ndjson.gz")
        if not info["complete"]:
            raise SystemExit(f"ChromaDB export incomplete: {info}")
    log(f"{name}: checksums and archive structure OK")
    return m


def restore_postgres(name: str, target: str) -> dict:
    m = verify(name)
    if target == DB:
        raise SystemExit("refusing to restore over the live database; restore elsewhere, then use promote")
    if not NAME_RE.match(target):
        raise SystemExit("target database name: lowercase letters, digits and underscore")
    exists = sh(["psql", "-d", "postgres", "-tA", "-c", f"SELECT 1 FROM pg_database WHERE datname = '{target}'"]).strip()
    if exists:
        raise SystemExit(f"database {target} already exists; choose another --target-db")
    sh(["createdb", "-T", "template0", target])
    sh(["pg_restore", "-d", target, "--no-owner", "--no-privileges", "--exit-on-error",
        str(BACKUP_DIR / name / "postgres.dump")])
    got = row_counts(target)
    expected = m["postgres"]["row_counts_at_start"]
    # Rows can be added during a live dump; fewer rows than at its start means loss.
    short = {t: (got.get(t), expected[t]) for t in TABLES if got.get(t, -1) < expected.get(t, 0)}
    if short:
        raise SystemExit(f"restored {target} but rows are missing: {short}")
    log(f"restored {name} into {target}: {got}")
    return {"target": target, "row_counts": got}


def promote(target: str, confirm: str):
    if confirm != f"REPLACE {DB}":
        raise SystemExit(f'type --confirm "REPLACE {DB}" to replace the live database')
    if not NAME_RE.match(target) or target == DB:
        raise SystemExit("invalid restored database name")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    old = f"{DB}_pre_restore_{stamp}"
    sql = (f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('{DB}', '{target}') "
           f"AND pid <> pg_backend_pid();")
    sh(["psql", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", sql,
        "-c", f'ALTER DATABASE "{DB}" RENAME TO "{old}";', "-c", f'ALTER DATABASE "{target}" RENAME TO "{DB}";'])
    log(f"{target} is now {DB}; the previous database is kept as {old}")


def drop(target: str, confirm: str):
    if confirm != f"DROP {target}" or target == DB or not target.startswith(f"{DB}_"):
        raise SystemExit(f'only restore copies ({DB}_...) can be dropped; type --confirm "DROP {target}"')
    sh(["dropdb", target])
    log(f"dropped {target}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["verify", "postgres", "promote", "drop"])
    ap.add_argument("name")
    ap.add_argument("--target-db", default="")
    ap.add_argument("--confirm", default="")
    a = ap.parse_args()
    if a.command == "verify":
        verify(a.name)
    elif a.command == "postgres":
        restore_postgres(a.name, a.target_db or f"{DB}_restore_{datetime.now(timezone.utc):%Y%m%d%H%M%S}")
    elif a.command == "promote":
        promote(a.name, a.confirm)
    else:
        drop(a.name, a.confirm)
    sys.exit(0)
