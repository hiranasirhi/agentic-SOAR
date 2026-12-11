# Backup and restore

The `backup` service takes a daily, verified backup of **PostgreSQL** (incidents, approvals, audit log, users, sessions and every other table) and **ChromaDB** (the AI's incident memory). It keeps backups by a daily, weekly and monthly schedule. Restores are tested and safe by default.

## What is in a backup set

`/backups/protego-<UTC time>/` (named volume `backup-data`, or `BACKUP_HOST_DIR`):

| File | Content | Checked by |
|---|---|---|
| `postgres.dump` | `pg_dump -Fc` (compressed custom format, restorable with `pg_restore`) | `pg_restore --list`. It must contain table data for `incidents`, `approval_requests`, `audit_log`, `learning_events`, `dashboard_users` and `agent_actions`. |
| `chroma.ndjson.gz` | every ChromaDB collection, record, document, metadata and **embedding** | an end marker whose counts must equal the records in the file and the declared collection sizes |
| `manifest.json` | creation time, SHA-256 and size of each file, row counts of the key tables, collection counts, `verified: true` | — |

A set is written to a hidden `.partial-…` directory and renamed only after both parts are verified. An interrupted backup therefore never looks complete. Leftover partial directories older than a day are removed.

**ChromaDB is backed up safely while running.** The backup service asks the orchestrator for an export (`GET /internal/backup/chroma`, protected by `BACKUP_TOKEN`). The orchestrator reads its collections while holding the same lock its writes use. The export is therefore a consistent snapshot, and the database files are never copied while in use.

## Schedule, retention and logging (`.env`)

| Variable | Default | Meaning |
|---|---|---|
| `BACKUP_TIME` | `02:30` | daily run, UTC |
| `BACKUP_KEEP_DAILY` / `WEEKLY` / `MONTHLY` | `7` / `4` / `6` | newest verified set per day, ISO week and month |
| `BACKUP_ON_START` | `false` | also back up when the container starts |
| `BACKUP_HOST_DIR` | `backup-data` | named volume, or a host or NAS path **outside the repository** |
| `BACKUP_TOKEN` | (none) | shared secret for the ChromaDB export. Generate a long random value. |

- **Missed runs are caught up.** If the host was off or Docker was stopped at `BACKUP_TIME`, the service backs up as soon as it starts again. It does this when no verified set exists from the most recent scheduled time or later, and logs "the last scheduled backup was missed - backing up now". It then returns to the normal schedule.
- **Retention** runs only after a verified backup, counts only verified sets, and never removes the newest one.
- **No overlap.** An exclusive `flock` stops two backups from running at once; a second one exits with "another backup is running".
- **Logs and status.** Each run logs to the container log (`docker compose logs backup`) and writes `status.json`. The status also goes to Redis `backup:status`, which the dashboard shows under **System → Integrations and backups**.
- **Credentials.** The backup container gets only the variables it needs, not the whole `.env`. It runs as an unprivileged user with `umask 077`. Logs and manifests never contain credentials.
- **Never committed.** `backups/`, `*.dump`, `*.ndjson.gz` and `*.sql.gz` are git-ignored, and CI fails if one is tracked.

## Commands

```bash
docker compose exec backup python backup.py run      # back up now
docker compose exec backup python backup.py list     # sets and their verification state
docker compose exec backup python backup.py status   # last result
```

## Restore PostgreSQL

Restoring is a three-step process. Each step is safe on its own.

```bash
# 1. verify the set: hashes plus archive structure
docker compose exec backup python restore.py verify protego-20261210T080506Z

# 2. restore into a NEW database; the live soar_db is never touched
docker compose exec backup python restore.py postgres protego-20261210T080506Z --target-db soar_db_restoretest
#    it then compares row counts with the manifest

# 3. only when you want to replace production (stop PROTEGO's services first):
docker compose stop dashboard-api orchestrator triage investigation response containment notification learning verification watchdog
docker compose exec backup python restore.py promote soar_db_restoretest --confirm "REPLACE soar_db"
#    the current soar_db is kept, renamed soar_db_pre_restore_<time>
docker compose up -d

# cleanup of a test restore
docker compose exec backup python restore.py drop soar_db_restoretest --confirm "DROP soar_db_restoretest"
```

Restoring over the live database directly is refused. `promote` and `drop` need the exact confirmation text.

## Restore ChromaDB

Restore into an empty directory with the orchestrator image (it has `chromadb`), then check it with a similarity query:

```bash
docker run --rm -u 10001 -e HOME=/tmp -v protego_backup-data:/backups:ro --entrypoint sh protego-orchestrator:latest -c '
  cd /app/orchestrator &&
  python chroma_backup.py summary /backups/<set>/chroma.ndjson.gz &&
  python chroma_backup.py restore /backups/<set>/chroma.ndjson.gz /tmp/chroma-restore &&
  python chroma_backup.py verify  /tmp/chroma-restore'
```

To put it in production:

1. Stop the orchestrator.
2. Restore into a fresh volume, mounted as the target directory instead of `/tmp/chroma-restore`.
3. Swap that volume in for `chromadb-data`, or copy its content into `chromadb-data` after moving the old content aside.
4. Start the orchestrator.

`restore` refuses a non-empty target directory.

## Verified on 2026-12-10

| Test | Result |
|---|---|
| Backup run | `postgres dump ok`, ChromaDB export complete (35 incidents, 6 false positives), set verified |
| `restore.py verify` | checksums and archive structure OK |
| Restore into `soar_db_restoretest` | row counts identical to live: incidents 13, approval_requests 6, audit_log 42, learning_events 50, dashboard_users 1, agent_actions 47 |
| Restore over `soar_db` | refused |
| `promote` with the wrong confirmation | refused |
| ChromaDB restore into an empty directory, then a similarity query | both collections restored with the same counts; `query_ok: true` |
| ChromaDB export without or with a wrong token | 403 |
| Second backup while one holds the lock | refused, and status not overwritten |
| Retention after two runs on the same day | older set of that day removed, newest kept |
| Unit tests (`tests/test_backup.py`) | GFS retention over 120 days, unverified sets ignored, truncated or embedding-less exports rejected, restore into an empty directory and refusal of a non-empty one |

Not done: promoting a restored database into production on the live system, which was deliberately not run. Off-host copies are also not handled; point `BACKUP_HOST_DIR` at a NAS or synced folder, or copy the sets elsewhere.
