"""PROTEGO backups: PostgreSQL (pg_dump custom format) + ChromaDB (logical export).

  python backup.py run        one backup now (also: docker compose exec backup python backup.py run)
  python backup.py schedule   run daily at BACKUP_TIME (UTC), forever (the container's default)
  python backup.py status     last result
  python backup.py list       backup sets with their verification state

A backup set is a directory  BACKUP_DIR/protego-<UTC time>/  with
  postgres.dump          pg_dump -Fc (compressed, restorable with pg_restore)
  chroma.ndjson.gz       every ChromaDB collection, record, metadata and embedding
  manifest.json          sha256 + size of each file, table row counts, collection counts
It is written to a hidden .partial directory and renamed only after both parts
are verified, so an incomplete set never looks complete. Retention runs only
after a verified backup, and never removes the newest verified set.

Credentials come from the environment (POSTGRES_PASSWORD or POSTGRES_PASSWORD_FILE,
BACKUP_TOKEN); nothing secret is written to logs or to the manifest.
"""

import fcntl
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

import chroma_backup

BACKUP_DIR = Path(os.getenv("BACKUP_DIR", "/backups"))
BACKUP_TIME = os.getenv("BACKUP_TIME", "02:30")          # UTC HH:MM
KEEP_DAILY = int(os.getenv("BACKUP_KEEP_DAILY", "7"))
KEEP_WEEKLY = int(os.getenv("BACKUP_KEEP_WEEKLY", "4"))
KEEP_MONTHLY = int(os.getenv("BACKUP_KEEP_MONTHLY", "6"))
CHROMA_URL = os.getenv("CHROMA_EXPORT_URL", "http://orchestrator:8000/internal/backup/chroma")
TABLES = ("incidents", "approval_requests", "audit_log", "learning_events", "dashboard_users", "agent_actions")
CHROMA_WAIT = int(os.getenv("BACKUP_CHROMA_WAIT_SECONDS", "300"))
STATUS_KEY = "backup:status"


def log(msg):
    print(f"[backup] {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ} {msg}", flush=True)


def pg_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("BACKUP_TOKEN")}
    pw = os.getenv("POSTGRES_PASSWORD") or ""
    pw_file = os.getenv("POSTGRES_PASSWORD_FILE")
    if pw_file and Path(pw_file).exists():
        pw = Path(pw_file).read_text().strip()
    env.update(PGHOST=os.getenv("POSTGRES_HOST", "postgres"), PGPORT=os.getenv("POSTGRES_PORT", "5432"),
               PGUSER=os.getenv("POSTGRES_USER", "soar_user"), PGPASSWORD=pw, PGCONNECT_TIMEOUT="10")
    return env


DB = os.getenv("POSTGRES_DB", "soar_db")


def sh(args, **kw):
    r = subprocess.run(args, env=pg_env(), capture_output=True, text=True, timeout=kw.pop("timeout", 3600), **kw)
    if r.returncode:
        raise RuntimeError(f"{args[0]} failed: {r.stderr.strip()[:400]}")
    return r.stdout


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def row_counts(db=DB) -> dict:
    out = sh(["psql", "-d", db, "-tA", "-F", "|", "-c",
              " UNION ALL ".join(f"SELECT '{t}', COUNT(*) FROM {t}" for t in TABLES)])
    return {line.split("|")[0]: int(line.split("|")[1]) for line in out.splitlines() if "|" in line}


def backup_postgres(dest: Path) -> dict:
    counts = row_counts()
    sh(["pg_dump", "-d", DB, "-Fc", "-Z", "6", "--no-owner", "--no-privileges", "-f", str(dest)])
    listing = sh(["pg_restore", "--list", str(dest)])
    missing = [t for t in TABLES if f"TABLE DATA public {t} " not in listing]
    if missing:
        raise RuntimeError(f"dump is missing table data for {missing}")
    return {"row_counts_at_start": counts, "entries": listing.count("\n")}


def open_chroma(token: str):
    """The export stream. The orchestrator may still be starting (host reboot),
    so a refused connection is retried for CHROMA_WAIT seconds."""
    deadline = time.monotonic() + CHROMA_WAIT
    while True:
        try:
            return requests.get(CHROMA_URL, headers={"X-Backup-Token": token}, stream=True, timeout=(10, 600))
        except requests.exceptions.ConnectionError:
            if time.monotonic() >= deadline:
                raise
            log("orchestrator not reachable yet - retrying in 5s")
            time.sleep(5)


def backup_chroma(dest: Path) -> dict:
    token = os.getenv("BACKUP_TOKEN", "")
    if not token:
        return {"skipped": "BACKUP_TOKEN not set"}
    with open_chroma(token) as r:
        if r.status_code != 200:
            raise RuntimeError(f"ChromaDB export answered HTTP {r.status_code}")
        with gzip.open(dest, "wb", compresslevel=6) as f:
            for chunk in r.iter_content(1 << 16):
                f.write(chunk)
    info = chroma_backup.summarise(dest)
    if not info["complete"]:
        raise RuntimeError(f"ChromaDB export incomplete: {info}")
    return info


def status_write(result: dict):
    tmp = BACKUP_DIR / ".status.json.tmp"
    tmp.write_text(json.dumps(result, indent=2, default=str))
    tmp.replace(BACKUP_DIR / "status.json")
    try:
        import redis
        redis.Redis(host=os.getenv("REDIS_HOST", "redis"), port=int(os.getenv("REDIS_PORT", "6379")),
                    socket_timeout=5).setex(STATUS_KEY, 86400 * 8, json.dumps(result, default=str))
    except Exception as e:
        log(f"could not publish status to Redis: {type(e).__name__}")


def sets() -> list:
    out = []
    for d in sorted(BACKUP_DIR.glob("protego-*")):
        m = d / "manifest.json"
        if d.is_dir() and m.exists():
            try:
                out.append((d, json.loads(m.read_text())))
            except ValueError:
                continue
    return out


def retention(now: datetime) -> list:
    """Grandfather-father-son: newest set per day / ISO week / month."""
    good = [(d, m) for d, m in sets() if m.get("verified")]
    if not good:
        return []
    keep = {good[-1][0]}
    buckets = (("%Y-%m-%d", KEEP_DAILY), ("%G-W%V", KEEP_WEEKLY), ("%Y-%m", KEEP_MONTHLY))
    for fmt, n in buckets:
        seen = []
        for d, m in reversed(good):
            key = datetime.fromisoformat(m["created_at"]).strftime(fmt)
            if key not in seen:
                seen.append(key)
                if len(seen) <= n:
                    keep.add(d)
    removed = []
    for d, _ in sets():
        if d not in keep:
            shutil.rmtree(d)
            removed.append(d.name)
    for p in BACKUP_DIR.glob(".partial-*"):
        if p.is_dir() and now.timestamp() - p.stat().st_mtime > 86400:
            shutil.rmtree(p)
    return removed


def run_once() -> dict:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    os.umask(0o077)
    lock = open(BACKUP_DIR / ".lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("another backup is running; not starting a second one")
        return {"ok": False, "error": "already running"}
    started = datetime.now(timezone.utc)
    name = f"protego-{started:%Y%m%dT%H%M%SZ}"
    work = BACKUP_DIR / f".partial-{name}"
    result = {"ok": False, "set": name, "started_at": started.isoformat(timespec="seconds")}
    try:
        work.mkdir(mode=0o700)
        log(f"starting {name}")
        pg = backup_postgres(work / "postgres.dump")
        log(f"postgres dump ok ({(work / 'postgres.dump').stat().st_size} bytes)")
        ch = backup_chroma(work / "chroma.ndjson.gz")
        log(f"chroma export: {ch}")
        files = {p.name: {"sha256": sha256(p), "bytes": p.stat().st_size} for p in work.iterdir() if p.is_file()}
        manifest = {"created_at": started.isoformat(timespec="seconds"), "database": DB, "postgres": pg,
                    "chroma": ch, "files": files, "verified": True,
                    "pg_dump_version": sh(["pg_dump", "--version"]).strip()}
        (work / "manifest.json").write_text(json.dumps(manifest, indent=2))
        work.rename(BACKUP_DIR / name)
        removed = retention(started)
        result.update(ok=True, finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                      bytes=sum(f["bytes"] for f in files.values()), chroma=ch.get("collections", ch),
                      tables=pg["row_counts_at_start"], removed=removed)
        log(f"finished {name}; retention removed {removed or 'nothing'}")
    except Exception as e:
        result.update(error=f"{type(e).__name__}: {e}"[:500], failed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        log(f"FAILED {name}: {result['error']}")
        shutil.rmtree(work, ignore_errors=True)
    finally:
        prev = {}
        try:
            prev = json.loads((BACKUP_DIR / "status.json").read_text())
        except (OSError, ValueError):
            pass
        result["last_success"] = result["set"] if result["ok"] else prev.get("last_success")
        status_write(result)
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    return result


def next_run(now: datetime) -> datetime:
    hh, mm = (int(x) for x in BACKUP_TIME.split(":"))
    t = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    return t if t > now else t + timedelta(days=1)


def overdue(now: datetime) -> bool:
    """True when the most recent scheduled run (BACKUP_TIME today or yesterday)
    has no verified set at or after it, e.g. because the host was off at
    BACKUP_TIME. The scheduler then backs up at start instead of waiting a day."""
    good = [m for _, m in sets() if m.get("verified")]
    if not good:
        return True
    newest = max(datetime.fromisoformat(m["created_at"]) for m in good)
    if newest.tzinfo is None:
        newest = newest.replace(tzinfo=timezone.utc)
    last_slot = next_run(now) - timedelta(days=1)
    return newest < last_slot


def schedule():
    if os.getenv("BACKUP_ON_START", "false").lower() in ("1", "true", "yes"):
        run_once()
    elif overdue(datetime.now(timezone.utc)):
        log("the last scheduled backup was missed - backing up now")
        run_once()
    while True:
        now = datetime.now(timezone.utc)
        target = next_run(now)
        log(f"next backup at {target:%Y-%m-%d %H:%M} UTC")
        time.sleep(max(1, (target - now).total_seconds()))
        run_once()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "run":
        sys.exit(0 if run_once()["ok"] else 1)
    elif cmd == "schedule":
        schedule()
    elif cmd == "status":
        p = BACKUP_DIR / "status.json"
        print(p.read_text() if p.exists() else "no backup has run yet")
    elif cmd == "list":
        for d, m in sets():
            print(f"{d.name}  verified={m.get('verified')}  "
                  f"{sum(f['bytes'] for f in m['files'].values())} bytes  chroma={m['chroma'].get('collections', m['chroma'])}")
    else:
        print(__doc__)
        sys.exit(2)
