"""Revision-scoped local evidence memory, first adapter: paired SQL receipts.

Private trusted store, not a tenant authorization service or semantic verifier.
A recall validates immutable citation bytes; it never executes a scanner/model.
"""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3

from .source_evidence import GitEvidence, MAX_BYTES, MAX_LINE
from .sql_selection import canonical, digest
from .sql_selection_receipt import export, read_checkpoint
from .sqli_audit import read_bound
from .sql_role_control import SOURCE

SCOPE_KEYS = {"repository", "commit", "runtime_sha256", "baseline_sha256", "source_scope_sha256"}
SCHEMA = "appsec.evidence-memory.v1"


def require(ok):
    if not ok:
        raise ValueError("Invalid evidence memory contract")


def hex_id(v):
    return isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) is not None


def validate_scope(scope):
    require(isinstance(scope, dict) and set(scope) == SCOPE_KEYS)
    require(isinstance(scope["repository"], str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", scope["repository"]))
    require(isinstance(scope["commit"], str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", scope["commit"]))
    require(all(hex_id(scope[k]) for k in SCOPE_KEYS - {"repository", "commit"}))
    return digest(scope)


def receipt_scope(envelope):
    require(isinstance(envelope, dict) and set(envelope) == {"payload", "sha256"})
    p = envelope["payload"]
    require(envelope["sha256"] == digest(p) and p["schema"] == "appsec.sql-selection-pair.v1")
    require(p["same_action"] is True and p["same_evidence"] is True and p["review_required"] is True)
    require(all(p[k]["reference_reproduced"] is True and p[k]["review_required"] is True
                and p[k]["status"] == "insufficient_evidence" and p[k]["tool_executions"] == 1
                for k in ("local", "hosted")))
    require(p["local"]["subject"] == p["hosted"]["subject"])
    require(p["local"]["evidence_sha256"] == p["hosted"]["evidence_sha256"])
    require(p["local"]["citation_ids"] == p["hosted"]["citation_ids"])
    scope = {k: p[k] for k in SCOPE_KEYS}
    validate_scope(scope)
    return scope


def citation_locations(source, path, refs):
    """Recover exact single-line SQL citations from the original Git blob."""
    require(isinstance(refs, list) and 1 <= len(refs) <= 400
            and refs == sorted(set(refs)) and all(hex_id(r) for r in refs))
    anchor = source.lookup(path, 1, 1)
    raw = source._git("cat-file", "blob", anchor["blob"])
    require(len(raw) <= MAX_BYTES and hashlib.sha256(raw).hexdigest() == anchor["sha256"])
    lines = raw.decode("utf-8").split("\n")
    if lines[-1] == "":
        lines.pop()
    require(len(lines) <= 10000)
    remaining = set(refs)
    found = []
    for line, text in enumerate(lines, 1):
        if len(text) > MAX_LINE:
            continue
        c = {k: anchor[k] for k in ("commit", "path", "blob", "sha256")}
        c.update(start=line, end=line, text=text)
        ref = hashlib.sha256(json.dumps(c, sort_keys=True, ensure_ascii=True).encode()).hexdigest()
        if ref in remaining:
            c["id"] = ref
            require(source.verify(c))
            found.append({k: c[k] for k in ("id", "start", "end", "blob", "sha256")})
            remaining.remove(ref)
    require(not remaining)
    return sorted(found, key=lambda c: c["id"])


def validate_record(record, source):
    require(isinstance(record, dict) and set(record) == {
        "schema","scope","subject","source_sha256","tool","evidence_sha256","links",
        "citations","receipt_sha256","review_required","status"})
    scope = record["scope"]
    validate_scope(scope)
    require(record["schema"] == SCHEMA and source.commit == scope["commit"])
    name = record["subject"]
    require(isinstance(name, str) and re.fullmatch(r"BenchmarkTest[0-9]{5}\.java", name))
    require(record["tool"] == "trace_collection_to_sql" and record["review_required"] is True
            and record["status"] == "insufficient_evidence")
    require(all(hex_id(record[k]) for k in ("source_sha256","evidence_sha256","receipt_sha256")))
    links = record["links"]
    require(isinstance(links,list) and 1 <= len(links) <= 100 and digest(links) == record["evidence_sha256"])
    refs = set()
    for row in links:
        require(isinstance(row,dict) and set(row) == {"file","read_line","sink_line","call_id","origin",
                "status","candidate_alert_ids","citation_ids","review_required"})
        require(row["file"] == name and row["status"] == "local_may_dependency" and row["review_required"] is True)
        require(row["origin"] in ("identifier_origin","literal_origin","unresolved"))
        require(all(type(row[k]) is int and row[k] > 0 for k in ("read_line","sink_line")))
        require(isinstance(row["call_id"],str) and re.fullmatch(r"sql-call-[0-9]+",row["call_id"]))
        require(isinstance(row["candidate_alert_ids"],list) and all(
            isinstance(x,str) and re.fullmatch(r"semgrep-[0-9]+",x) for x in row["candidate_alert_ids"]))
        require(isinstance(row["citation_ids"],list) and bool(row["citation_ids"])
                and all(hex_id(x) for x in row["citation_ids"]))
        refs.update(row["citation_ids"])
    citations = record["citations"]
    require(isinstance(citations,list) and 1 <= len(citations) <= 400)
    require([c["id"] for c in citations] == sorted(refs))
    line_ids = {}
    for c in citations:
        require(set(c) == {"id","start","end","blob","sha256"} and c["start"] == c["end"])
        actual = source.lookup(SOURCE+name,c["start"],c["end"])
        require(all(actual[k] == c[k] for k in c) and actual["sha256"] == record["source_sha256"])
        line_ids[c["start"]] = c["id"]
    for row in links:
        require(all(line_ids.get(row[k]) in row["citation_ids"] for k in ("read_line","sink_line")))
    return record


def make_record(envelope, contract, outputs, source):
    scope = receipt_scope(envelope)
    p = envelope["payload"]
    require(source.commit == scope["commit"] and digest(contract["runtime_hashes"]) == scope["runtime_sha256"])
    require(contract["baseline_sha256"] == scope["baseline_sha256"]
            and digest(contract["source_hashes"]) == scope["source_scope_sha256"])
    name = p["local"]["subject"]
    require(isinstance(name,str) and re.fullmatch(r"BenchmarkTest[0-9]{5}\.java",name))
    links = outputs["investigate"]["links"]
    require(digest(links) == p["local"]["evidence_sha256"] and len(links) == p["local"]["dependency_witnesses"])
    record = {"schema":SCHEMA,"scope":scope,"subject":name,"source_sha256":contract["source_hashes"][name],
              "tool":"trace_collection_to_sql","evidence_sha256":digest(links),"links":links,
              "citations":citation_locations(source,SOURCE+name,p["local"]["citation_ids"]),
              "receipt_sha256":envelope["sha256"],"review_required":True,"status":"insufficient_evidence"}
    return validate_record(record,source)


def private_path(path, create=False):
    path = Path(path)
    require(path.is_absolute() and path.parent.is_dir() and not path.parent.is_symlink()
            and not path.parent.stat().st_mode & 0o077)
    if create:
        try:
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
        except FileExistsError:
            pass
    require(path.is_file() and not path.is_symlink() and not path.stat().st_mode & 0o077)
    return path


def remember(database, record, source):
    validate_record(record,source)
    key=validate_scope(record["scope"])
    raw=canonical(record)
    require(len(raw)<=1024*1024)
    path=private_path(database,create=True)
    with closing(sqlite3.connect(path,timeout=15)) as db:
        db.execute("PRAGMA synchronous=FULL")
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS evidence_memory (scope TEXT NOT NULL,subject TEXT NOT NULL,body BLOB NOT NULL,sha256 TEXT NOT NULL,PRIMARY KEY(scope,subject))")
            prior=db.execute("SELECT body,sha256 FROM evidence_memory WHERE scope=? AND subject=?",
                             (key,record["subject"])).fetchone()
            checksum=hashlib.sha256(raw).hexdigest()
            if prior is not None:
                # Preserve the original provenance rather than silently replace it.
                require(prior==(raw,checksum))
                return False
            db.execute("INSERT INTO evidence_memory VALUES (?,?,?,?)",(key,record["subject"],raw,checksum))
    return True


def recall(database, scope, subject, source):
    key=validate_scope(scope)
    require(source.commit == scope["commit"])
    require(isinstance(subject,str) and re.fullmatch(r"BenchmarkTest[0-9]{5}\.java",subject))
    path=private_path(database)
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        row=db.execute("SELECT body,sha256 FROM evidence_memory WHERE scope=? AND subject=?",
                       (key,subject)).fetchone()
    if row is None:
        return None
    raw,checksum=row
    require(isinstance(raw,bytes) and len(raw)<=1024*1024 and hashlib.sha256(raw).hexdigest()==checksum)
    record=json.loads(raw)
    require(record["scope"]==scope and record["subject"]==subject)
    return validate_record(record,source)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    for action in ("import-sql","recall-sql"):
        cmd=sub.add_parser(action)
        cmd.add_argument("checkout",type=Path)
        cmd.add_argument("database",type=Path)
        cmd.add_argument("receipt",type=Path)
        if action=="import-sql":
            for name in ("baseline","local_db","hosted_db","ledger"):
                cmd.add_argument(name,type=Path)
    a=p.parse_args()
    envelope=json.loads(read_bound(a.receipt,1024*1024))
    scope=receipt_scope(envelope)
    source=GitEvidence(a.checkout,scope["commit"])
    inserted=None
    if a.action=="import-sql":
        # Reproduce the validated receipt from the original read-only artifacts.
        require(canonical(export(a.baseline,a.local_db,a.hosted_db,a.ledger))==canonical(envelope))
        contract,outputs=read_checkpoint(a.local_db)
        inserted=remember(a.database,make_record(envelope,contract,outputs,source),source)
    name=envelope["payload"]["local"]["subject"]
    record=recall(a.database,scope,name,source)
    if record is not None:
        require(record["receipt_sha256"]==envelope["sha256"]
                and record["evidence_sha256"]==envelope["payload"]["local"]["evidence_sha256"])
    print(json.dumps({"schema":SCHEMA,"status":"memory_hit" if record else "memory_miss",
                      "inserted":inserted,"scope":scope,"subject":name,
                      "dependency_witnesses":len(record["links"]) if record else 0,
                      "citations_revalidated":len(record["citations"]) if record else 0,
                      "evidence_sha256":record["evidence_sha256"] if record else None,
                      "receipt_sha256":record["receipt_sha256"] if record else None,
                      "analysis_tool_executions":0,"hosted_requests":0,"review_required":True,
                      "limitations":["exact_scope_only","trusted_local_store_not_attestation",
                                     "no_cross_revision_promotion","not_semantic_reverification"]},indent=2))
    return 0 if record else 2


if __name__=="__main__":
    raise SystemExit(main())
