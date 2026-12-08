"""Join archived SQL scanner observations and local AST evidence on immutable sources.

Trusted local adapters; syntactic observations and possible dependencies, not
taint, vulnerability, remediation or compliance decisions. No model calls.
"""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile

from .durable_workflow import advance
from .sqli_audit import ARTIFACT_SHA256, read_bound
from .sqli_benchmark import normalized_path, RULES
from .source_evidence import GitEvidence
from .sql_evidence import KINDS as SQL_KINDS
from .collection_evidence import KINDS as ORIGINS

ROLES = ("A1", "A2", "A3", "A4")
SOURCE = "src/main/java/org/owasp/benchmark/testcode/"
CALLS = {"jdbc_call", "framework_call"}
MAX_ARTIFACT = 32 * 1024 * 1024


def require(ok):
    if not ok:
        raise ValueError("Invalid SQL evidence handoff")


def recorded_scan(path):
    """Read just the known artifact, never extract a ZIP or execute its files."""
    path = Path(path)
    if path.is_dir():
        return read_bound(path/"semgrep.json", MAX_ARTIFACT, ARTIFACT_SHA256)
    require(path.is_file() and not path.is_symlink())
    with ZipFile(path) as bundle:
        matches = [i for i in bundle.infolist() if i.filename == "semgrep.json"]
        require(len(matches) == 1 and matches[0].file_size <= MAX_ARTIFACT)
        with bundle.open(matches[0]) as stream:
            raw = stream.read(MAX_ARTIFACT + 1)
    require(len(raw) <= MAX_ARTIFACT and hashlib.sha256(raw).hexdigest() == ARTIFACT_SHA256)
    return raw


def cite(source, manifest, name, line):
    require(name in manifest and type(line) is int and line > 0)
    c = source.lookup(SOURCE+name, line, line)
    require(c["sha256"] == manifest[name] and source.verify(c))
    return c["id"]


def ingest(doc, source, manifest):
    require(isinstance(doc.get("errors"), list) and not doc["errors"] and not doc.get("skipped_rules"))
    scanned = [normalized_path(p) for p in doc["paths"]["scanned"]]
    require(len(scanned) == len(set(scanned)) and set(scanned) == set(manifest))
    require(isinstance(doc["results"], list) and len(doc["results"]) <= 10000)
    rows = []
    for index, row in enumerate(doc["results"]):
        name = normalized_path(row["path"])
        rule = row["check_id"].rsplit(".", 1)[-1]
        start, end = row["start"]["line"], row["end"]["line"]
        require(rule in RULES and type(start) is int and type(end) is int and 1 <= start <= end)
        refs = sorted({cite(source, manifest, name, n) for n in (start, end)})
        rows.append({"id": f"semgrep-{index}", "file": name, "rule": rule,
                     "start_line": start, "end_line": end, "citation_ids": refs})
    return {"role": "A1", "commit": source.commit, "files": sorted(manifest),
            "observations": rows, "rule_counts": dict(Counter(r["rule"] for r in rows)),
            "origin": "recorded_custom_semgrep_baseline", "fresh_scanner_runs": 0}


def correlate(a1, rows, source, manifest):
    require(a1["role"] == "A1" and a1["commit"] == source.commit)
    require(a1["files"] == sorted(manifest))
    by_file = defaultdict(list)
    for alert in a1["observations"]:
        by_file[alert["file"]].append(alert)
    calls, constants = [], []
    for row in rows:
        name, line, kind = row["file"], row["line"], row["kind"]
        require(name in manifest and row["sha256"] == manifest[name] and kind in SQL_KINDS)
        require(isinstance(row["detail"], str) and re.fullmatch(r"[A-Za-z0-9_]{1,80}", row["detail"]))
        item = {"file": name, "line": line, "kind": kind, "detail": row["detail"],
                "citation_id": cite(source, manifest, name, line)}
        if kind in CALLS:
            item["id"] = f"sql-call-{len(calls)}"
            item["candidate_alert_ids"] = [a["id"] for a in by_file[name]
                                           if a["start_line"] <= line <= a["end_line"]]
            calls.append(item)
        else:
            constants.append(item)
    counts = Counter((r["file"],r["line"]) for r in calls)
    for call in calls:
        call["relationship"] = ("ambiguous_call_line" if counts[call["file"],call["line"]] != 1
                                else "candidate_range_overlap" if call["candidate_alert_ids"]
                                else "no_overlapping_alert_range")
    matched = {i for c in calls for i in c["candidate_alert_ids"]}
    return {"role": "A2", "commit": source.commit, "calls": calls, "constant_observations": constants,
            "relationship_counts": dict(Counter(c["relationship"] for c in calls)),
            "scanner_alerts_without_call_overlap": [a["id"] for a in a1["observations"] if a["id"] not in matched],
            "limitations": ["range_overlap_not_semantic_equivalence", "taint_alert_may_focus_argument",
                            "no_overlap_not_negative_verdict"]}


def investigate(a2, reads, links, source, manifest):
    require(a2["role"] == "A2" and a2["commit"] == source.commit)
    origins = defaultdict(list)
    read_observations = []
    for row in reads:
        name, line, kind = row["file"], row["line"], row["kind"]
        require(name in manifest and row["sha256"] == manifest[name] and kind in ORIGINS)
        created, origin = row["created_line"], row["origin_line"]
        require(type(created) is int and type(line) is int and 1 <= created <= line)
        require(origin is None if kind == "unresolved" else type(origin) is int and created < origin <= line)
        ref_lines = {created,line} | ({origin} if origin is not None else set())
        item = {"file": name, "line": line, "kind": kind,
                "citation_ids": sorted({cite(source,manifest,name,n) for n in ref_lines})}
        origins[name,line].append(item)
        read_observations.append(item)
    calls = defaultdict(list)
    for call in a2["calls"]:
        calls[call["file"],call["line"],call["detail"]].append(call)
    results, seen = [], set()
    for row in links:
        name, read, sink, method = row["file"], row["read_line"], row["sink_line"], row["method"]
        require(name in manifest and row["sha256"] == manifest[name] and row["status"] == "local_may_dependency")
        key = (name,read,sink,method)
        require(key not in seen)
        seen.add(key)
        origin = origins[name,read]
        candidates = calls[name,sink,method]
        require(len(origin) == len(candidates) == 1 and origin[0]["kind"] == row["origin"])
        call = candidates[0]
        results.append({"file": name, "read_line": read, "sink_line": sink,
                        "call_id": call["id"], "origin": row["origin"],
                        "status": "local_may_dependency", "candidate_alert_ids": call["candidate_alert_ids"],
                        "citation_ids": sorted(set(origin[0]["citation_ids"]) | {call["citation_id"]}),
                        "review_required": True})
    return {"role": "A3", "commit": source.commit, "collection_reads": read_observations,
            "links": results, "origin_counts": dict(Counter(r["origin"] for r in results)),
            "model_attempts": 0, "limitations": ["syntactic_possible_dependency_only",
                                                 "no_request_origin_or_sanitizer_proof"]}


def review(a1, a2, a3):
    require(a1["commit"] == a2["commit"] == a3["commit"])
    items = []
    for name in a1["files"]:
        alerts = [a for a in a1["observations"] if a["file"] == name]
        calls = [c for c in a2["calls"] if c["file"] == name]
        links = [l for l in a3["links"] if l["file"] == name]
        question = ("inspect_collection_origin_and_sql_argument" if links
                    else "investigate_scanner_alert_context" if alerts
                    else "investigate_unflagged_sql_call" if calls
                    else "insufficient_observations_not_clean")
        refs = {ref for a in alerts for ref in a["citation_ids"]}
        refs.update(c["citation_id"] for c in calls)
        refs.update(ref for l in links for ref in l["citation_ids"])
        items.append({"file": name, "question": question, "status": "insufficient_evidence",
                      "alert_ids": [a["id"] for a in alerts], "call_ids": [c["id"] for c in calls],
                      "citation_ids": sorted(refs), "review_required": True})
    return {"role": "A4", "commit": a1["commit"], "items": items,
            "question_counts": dict(Counter(i["question"] for i in items)),
            "status": "insufficient_evidence", "review_required": True}


def advance_sql(database, contract, source, manifest, scan, inventory, dependencies):
    require(contract["schema"] == "appsec.sql-role-control.v1")
    require(contract["commit"] == source.commit and contract["source_hashes"] == manifest)
    def execute(role, inputs):
        if role == "A1":
            return ingest(scan(), source, manifest)
        if role == "A2":
            return correlate(inputs["A1"], inventory(), source, manifest)
        if role == "A3":
            reads, links = dependencies()
            return investigate(inputs["A2"], reads, links, source, manifest)
        if role == "A4":
            return review(inputs["A1"], inputs["A2"], inputs["A3"])
        raise ValueError("Unknown role")
    return advance(database, contract, execute, stages=ROLES)
