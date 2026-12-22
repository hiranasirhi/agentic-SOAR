"""Backup service: GFS retention and the ChromaDB export format (and restore when chromadb is installed)."""
import gzip
import json
from datetime import datetime, timedelta, timezone

import pytest

# ------------------------------------------------------------------ backups
fcntl = pytest.importorskip("fcntl", reason="the backup service runs on Linux")


@pytest.fixture
def backup(tmp_path, monkeypatch):
    import backup as mod
    monkeypatch.setattr(mod, "BACKUP_DIR", tmp_path)
    return mod


def _make_set(root, when: datetime, verified=True):
    d = root / f"protego-{when:%Y%m%dT%H%M%SZ}"
    d.mkdir()
    (d / "manifest.json").write_text(json.dumps({"created_at": when.isoformat(), "verified": verified}))
    return d.name


def test_retention_keeps_daily_weekly_monthly(backup):
    start = datetime(2026, 1, 1, 2, 30, tzinfo=timezone.utc)
    names = [_make_set(backup.BACKUP_DIR, start + timedelta(days=i)) for i in range(120)]
    removed = backup.retention(start + timedelta(days=120))
    kept = sorted(p.name for p in backup.BACKUP_DIR.glob("protego-*"))
    assert names[-1] in kept                                    # newest always kept
    assert set(names[-7:]) <= set(kept)                         # 7 daily
    assert len(kept) <= backup.KEEP_DAILY + backup.KEEP_WEEKLY + backup.KEEP_MONTHLY
    assert len(kept) + len(removed) == 120
    months = {n[8:14] for n in kept}
    assert len(months) >= 4                                     # monthly sets reach back


def test_retention_never_counts_unverified_sets(backup):
    now = datetime(2026, 3, 1, tzinfo=timezone.utc)
    good = _make_set(backup.BACKUP_DIR, now - timedelta(days=1))
    for i in range(10):
        _make_set(backup.BACKUP_DIR, now - timedelta(hours=i), verified=False)
    backup.retention(now)
    assert good in [p.name for p in backup.BACKUP_DIR.glob("protego-*")]


def test_retention_with_no_verified_set_removes_nothing(backup):
    now = datetime(2026, 3, 1, tzinfo=timezone.utc)
    for i in range(3):
        _make_set(backup.BACKUP_DIR, now - timedelta(days=i), verified=False)
    assert backup.retention(now) == []
    assert len(list(backup.BACKUP_DIR.glob("protego-*"))) == 3


def test_overdue_catches_up_missed_runs(backup, monkeypatch):
    monkeypatch.setattr(backup, "BACKUP_TIME", "02:30")
    now = datetime(2026, 3, 2, 8, 0, tzinfo=timezone.utc)        # today's 02:30 slot has passed
    assert backup.overdue(now)                                   # nothing yet
    _make_set(backup.BACKUP_DIR, now - timedelta(hours=1), verified=False)
    assert backup.overdue(now)                                   # only an unverified set
    _make_set(backup.BACKUP_DIR, datetime(2026, 3, 1, 20, 0, tzinfo=timezone.utc))
    assert backup.overdue(now)                                   # newest predates today's slot
    _make_set(backup.BACKUP_DIR, datetime(2026, 3, 2, 2, 31, tzinfo=timezone.utc))
    assert not backup.overdue(now)                               # today's run happened
    early = datetime(2026, 3, 2, 1, 0, tzinfo=timezone.utc)      # before today's slot:
    assert not backup.overdue(early)                             # yesterday's slot is covered


def test_next_run(backup, monkeypatch):
    monkeypatch.setattr(backup, "BACKUP_TIME", "02:30")
    assert backup.next_run(datetime(2026, 5, 1, 1, 0, tzinfo=timezone.utc)).hour == 2
    assert backup.next_run(datetime(2026, 5, 1, 3, 0, tzinfo=timezone.utc)).day == 2


def _export(path, rows):
    with gzip.open(path, "wt", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")


EXPORT = [
    {"type": "collection", "name": "incidents", "metadata": {"hnsw:space": "cosine"}, "count": 2},
    {"type": "record", "collection": "incidents", "id": "a", "document": "ssh brute force", "metadata": {"sev": 8},
     "embedding": [0.1, 0.2, 0.3]},
    {"type": "record", "collection": "incidents", "id": "b", "document": "port scan", "metadata": {"sev": 4},
     "embedding": [0.3, 0.1, 0.0]},
    {"type": "end", "collections": {"incidents": 2}},
]


def test_chroma_export_complete(tmp_path):
    import chroma_backup
    p = tmp_path / "chroma.ndjson.gz"
    _export(p, EXPORT)
    assert chroma_backup.summarise(p) == {"complete": True, "collections": {"incidents": 2}}


def test_chroma_export_truncated_is_incomplete(tmp_path):
    import chroma_backup
    p = tmp_path / "chroma.ndjson.gz"
    _export(p, EXPORT[:2])
    assert chroma_backup.summarise(p)["complete"] is False


def test_chroma_export_without_embedding_rejected(tmp_path):
    import chroma_backup
    p = tmp_path / "chroma.ndjson.gz"
    rows = json.loads(json.dumps(EXPORT))
    rows[1]["embedding"] = None
    _export(p, rows)
    with pytest.raises(ValueError):
        chroma_backup.summarise(p)


def test_chroma_restore_and_query(tmp_path):
    pytest.importorskip("chromadb")
    import chroma_backup
    p = tmp_path / "chroma.ndjson.gz"
    _export(p, EXPORT)
    target = tmp_path / "restored"
    out = chroma_backup.restore(p, target)
    assert out["restored"] == {"incidents": 2}
    v = chroma_backup.verify(target)
    assert v["incidents"] == {"count": 2, "query_ok": True}
    with pytest.raises(SystemExit):
        chroma_backup.restore(p, target)     # never into a non-empty directory


def test_chroma_export_waits_for_the_orchestrator(backup, monkeypatch):
    import requests
    answers = [requests.exceptions.ConnectionError("starting"), "stream"]

    def get(*a, **kw):
        x = answers.pop(0)
        if isinstance(x, Exception):
            raise x
        return x

    monkeypatch.setattr(backup.requests, "get", get)
    monkeypatch.setattr(backup.time, "sleep", lambda s: None)
    assert backup.open_chroma("t") == "stream"
    monkeypatch.setattr(backup, "CHROMA_WAIT", 0)
    answers.append(requests.exceptions.ConnectionError("down"))
    with pytest.raises(requests.exceptions.ConnectionError):
        backup.open_chroma("t")
