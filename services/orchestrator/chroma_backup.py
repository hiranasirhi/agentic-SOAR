"""Logical backup and restore of PROTEGO's ChromaDB memory.

Export (inside the running orchestrator, which owns the embedded database):
every collection's metadata, then every record with its id, document,
metadata and stored embedding, as NDJSON. memory.write_lock is held for the
whole export, so no write can land half-way and the snapshot is consistent.
Embeddings are exported as stored, so a restore needs no embedding model and
gives identical retrieval.

Restore (offline, into a NEW directory; never over a live store):
  python -m orchestrator.chroma_backup restore /backups/<set>/chroma.ndjson.gz /data/chromadb_restore
  python -m orchestrator.chroma_backup verify  /data/chromadb_restore
"""

import gzip
import json
import os
import sys

PAGE = 500


def export_lines():
    """Yields NDJSON lines. Raises RuntimeError when memory is unavailable."""
    from orchestrator import memory
    if not memory._ensure_ready():
        raise RuntimeError("ChromaDB is not ready")
    with memory.write_lock:
        client = memory._client
        collections = [client.get_collection(c.name if hasattr(c, "name") else c) for c in client.list_collections()]
        for col in collections:
            count = col.count()
            yield json.dumps({"type": "collection", "name": col.name, "metadata": col.metadata or {}, "count": count}) + "\n"
            for offset in range(0, count, PAGE):
                page = col.get(include=["documents", "metadatas", "embeddings"], limit=PAGE, offset=offset)
                embeddings = page.get("embeddings")
                for i, rid in enumerate(page["ids"]):
                    emb = embeddings[i] if embeddings is not None else None
                    yield json.dumps({"type": "record", "collection": col.name, "id": rid,
                                      "document": (page.get("documents") or [None] * len(page["ids"]))[i],
                                      "metadata": (page.get("metadatas") or [None] * len(page["ids"]))[i],
                                      "embedding": [float(x) for x in emb] if emb is not None else None}) + "\n"
        yield json.dumps({"type": "end", "collections": {c.name: c.count() for c in collections}}) + "\n"


def _read(path):
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def summarise(path) -> dict:
    """Counts per collection, and whether the file is complete."""
    seen, declared, end = {}, {}, None
    for row in _read(path):
        if row["type"] == "collection":
            declared[row["name"]] = row["count"]
            seen.setdefault(row["name"], 0)
        elif row["type"] == "record":
            seen[row["collection"]] = seen.get(row["collection"], 0) + 1
            if row.get("embedding") is None:
                raise ValueError(f"record {row['id']} has no embedding")
        elif row["type"] == "end":
            end = row["collections"]
    return {"complete": end is not None and end == seen == declared, "collections": seen}


def restore(path, target_dir) -> dict:
    import chromadb
    if os.path.exists(target_dir) and os.listdir(target_dir):
        raise SystemExit(f"{target_dir} is not empty; restore only into a new, empty directory")
    info = summarise(path)
    if not info["complete"]:
        raise SystemExit(f"backup file is incomplete or inconsistent: {info}")
    client = chromadb.PersistentClient(path=target_dir)
    cols, batch = {}, {}

    def flush(name):
        b = batch.pop(name, None)
        if b and b["ids"]:
            cols[name].add(**b)

    for row in _read(path):
        if row["type"] == "collection":
            # No embedding function needed: vectors are restored as stored.
            cols[row["name"]] = client.create_collection(row["name"], metadata=row["metadata"] or None,
                                                         embedding_function=None)
        elif row["type"] == "record":
            b = batch.setdefault(row["collection"], {"ids": [], "documents": [], "metadatas": [], "embeddings": []})
            b["ids"].append(row["id"])
            b["documents"].append(row["document"])
            b["metadatas"].append(row["metadata"] or None)
            b["embeddings"].append(row["embedding"])
            if len(b["ids"]) >= PAGE:
                flush(row["collection"])
    for name in list(batch):
        flush(name)
    got = {name: c.count() for name, c in cols.items()}
    if got != info["collections"]:
        raise SystemExit(f"restored counts {got} differ from the backup {info['collections']}")
    return {"restored": got, "target": target_dir}


def verify(target_dir) -> dict:
    """Open a restored store and run a similarity query with a stored vector."""
    import chromadb
    client = chromadb.PersistentClient(path=target_dir)
    out = {}
    for c in client.list_collections():
        col = client.get_collection(c.name if hasattr(c, "name") else c, embedding_function=None)
        n = col.count()
        result = {"count": n}
        if n:
            first = col.get(limit=1, include=["embeddings"])
            hits = col.query(query_embeddings=[list(first["embeddings"][0])], n_results=min(3, n))
            result["query_ok"] = hits["ids"][0][0] == first["ids"][0]
        out[col.name] = result
    return out


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "restore" and len(sys.argv) == 4:
        print(json.dumps(restore(sys.argv[2], sys.argv[3])))
    elif cmd == "verify" and len(sys.argv) == 3:
        print(json.dumps(verify(sys.argv[2])))
    elif cmd == "summary" and len(sys.argv) == 3:
        print(json.dumps(summarise(sys.argv[2])))
    else:
        print(__doc__)
        sys.exit(2)
