"""Durable deterministic evidence collection, one atomic step per invocation.

Use a trusted local SQLite file in a private directory. This is not a model
checkpoint, a tenant authorization boundary or a cryptographic event log.
"""
from contextlib import closing
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from .investigation import MAX_EXCERPT_BYTES, _validate_targets
from .source_evidence import EvidenceError, GitEvidence


class CheckpointError(ValueError):
    pass


def advance(database, run_id, repository_id, checkout, commit, targets, *, context=None):
    """Collect at most one new target, or return the revalidated saved result.

    Interrupted read-only operations may be retried. Completed steps are not
    appended again. A missing target is terminal for this execution contract.
    """
    targets = tuple(targets)
    _validate_targets(targets)
    if (not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", run_id) or
            not isinstance(repository_id, str) or not 1 <= len(repository_id) <= 256):
        raise CheckpointError("Invalid execution identity")
    checkout = Path(checkout).resolve()
    source = GitEvidence(checkout, commit)
    modules = (Path(__file__), Path(__file__).with_name("investigation.py"),
               Path(__file__).with_name("source_evidence.py"))
    contract = json.dumps({"repository": repository_id, "checkout": str(checkout),
                           "commit": commit, "targets": [asdict(t) for t in targets],
                           "context": context,
                           "policy": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                      for p in modules}}, sort_keys=True)
    with closing(sqlite3.connect(database, timeout=15)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS executions (id TEXT PRIMARY KEY, contract TEXT NOT NULL)")
        db.execute("""CREATE TABLE IF NOT EXISTS steps (
            run TEXT NOT NULL, ordinal INTEGER NOT NULL, target TEXT NOT NULL,
            citation TEXT, PRIMARY KEY(run, ordinal), UNIQUE(run, target))""")
        db.execute("INSERT OR IGNORE INTO executions VALUES (?, ?)", (run_id, contract))
        stored = db.execute("SELECT contract FROM executions WHERE id=?", (run_id,)).fetchone()[0]
        if stored != contract:
            raise CheckpointError("Execution contract changed")
        rows = db.execute("SELECT ordinal,target,citation FROM steps WHERE run=? ORDER BY ordinal",
                          (run_id,)).fetchall()
        if len(rows) > len(targets):
            raise CheckpointError("Invalid checkpoint length")
        evidence, events = {}, []
        for index, (ordinal, target_id, raw) in enumerate(rows):
            target = targets[index]
            if ordinal != index or target_id != target.id:
                raise CheckpointError("Invalid checkpoint sequence")
            if raw is not None:
                try:
                    citation = json.loads(raw)
                    if (not isinstance(citation, dict) or citation.get("path") != target.path or
                            citation.get("start") != target.start or citation.get("end") != target.end or
                            not source.verify(citation) or
                            len(citation["text"].encode("utf-8")) > MAX_EXCERPT_BYTES):
                        raise CheckpointError("Checkpoint citation invalid")
                except (TypeError, KeyError, UnicodeError, json.JSONDecodeError, EvidenceError) as exc:
                    raise CheckpointError("Checkpoint citation invalid") from exc
                evidence[target_id] = citation
            events.append({"step": index + 1, "action": "lookup", "target": target_id,
                           "status": "collected" if raw is not None else "unavailable"})
        if len(rows) < len(targets):
            index = len(rows)
            target = targets[index]
            try:
                citation = source.lookup(target.path, target.start, target.end)
                if len(citation["text"].encode("utf-8")) > MAX_EXCERPT_BYTES:
                    raise EvidenceError("Excerpt budget exceeded")
            except (EvidenceError, UnicodeError):
                citation = None
            if citation is not None:
                if not source.verify(citation):
                    raise CheckpointError("New citation failed verification")
                evidence[target.id] = citation
            db.execute("INSERT INTO steps VALUES (?,?,?,?)", (run_id, index, target.id,
                       json.dumps(citation, sort_keys=True) if citation is not None else None))
            events.append({"step": index + 1, "action": "lookup", "target": target.id,
                           "status": "collected" if citation is not None else "unavailable"})
        complete = len(events) == len(targets)
        missing = sorted({t.id for t in targets} - set(evidence))
        status = "paused" if not complete else "needs_review" if missing else "evidence_ready"
        reason = "more_targets_pending" if not complete else "incomplete_evidence" if missing else "citations_revalidated"
        return {"run_id": run_id, "repository_id": repository_id, "commit": commit,
                "mode": "deterministic_checkpoint", "status": status, "reason": reason,
                "review_required": True, "model_requests": 0, "evidence": evidence,
                "missing_targets": missing, "events": events}
