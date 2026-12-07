"""Versioned, review-only projection of the deterministic integration control.

A digest detects accidental changes, not producer authenticity. Admission must
be restricted to an authenticated worker; this module grants no permissions.
"""
import hashlib
import json
import re

SCHEMA = "appsec.workflow.v1"
MAX_BYTES = 1024 * 1024


def require(ok):
    if not ok:
        raise ValueError("Invalid workflow handoff")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def hex_id(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def project(repository, execution_id, result):
    require(isinstance(repository, str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) and len(repository) <= 200)
    require(isinstance(execution_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", execution_id))
    commit = result["commit"]
    require(isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit))
    require(result["mode"] == "deterministic_four_role_control" and result["review_required"] is True and
            result["model_attempts"] == 0 and result["fresh_scanner_runs"] == 0)
    a1 = result["A1"]
    require(a1["mode"] in ("archive_ingestion", "live_receipt_ingestion"))
    counts = {k: a1[k] for k in ("observations", "evidence_ready")}
    require(all(type(v) is int and 0 <= v <= 1000 for v in counts.values()) and counts["evidence_ready"] <= counts["observations"])
    scanner = dict(mode=a1["mode"], **counts, coverage=a1["coverage"])
    require(scanner["coverage"] == ("archived_digest_observations_only" if a1["mode"] == "archive_ingestion" else "pinned_development_digest_observations_only"))
    if a1["mode"] == "live_receipt_ingestion":
        require(type(a1["execution_attempts"]) is int and 2 <= a1["execution_attempts"] <= 4)
        scanner["execution_attempts"] = a1["execution_attempts"]
    groups = []
    identities = set()
    for group in result["A2"]["groups"]:
        require(group["relationship"] in ("single_observation", "candidate_shared_location", "ambiguous_same_engine") and type(group["severity_conflict"]) is bool)
        rows = []
        for r in group["observations"]:
            row = {k: r[k] for k in ("tool", "source_ref", "location_index", "source_path", "line", "rule", "severity", "status", "citation_id")}
            require(row["tool"] in ("semgrep", "pmd") and isinstance(row["source_ref"], str) and re.fullmatch(r"[0-9a-f]{64}#/runs/[0-9]+/results/[0-9]+", row["source_ref"]))
            require(type(row["location_index"]) is int and row["location_index"] >= 0 and type(row["line"]) is int and row["line"] >= 1)
            require(isinstance(row["source_path"], str) and re.fullmatch(r"[A-Za-z0-9_./$-]{1,512}", row["source_path"]) and not row["source_path"].startswith("/") and not set(row["source_path"].split("/")) & {"", ".", ".."})
            require(isinstance(row["rule"], str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", row["rule"]) and row["severity"] in ("error", "warning", "note", "none"))
            require(row["status"] in ("evidence_ready", "needs_review") and (hex_id(row["citation_id"]) if row["status"] == "evidence_ready" else row["citation_id"] is None or hex_id(row["citation_id"])))
            identity = (row["tool"], row["source_ref"], row["location_index"])
            require(identity not in identities)
            identities.add(identity)
            rows.append(row)
        require(bool(rows))
        groups.append(dict(relationship=group["relationship"], severity_conflict=group["severity_conflict"], observations=rows))
    require(len(identities) == counts["observations"] and sum(r["status"] == "evidence_ready" for g in groups for r in g["observations"]) == counts["evidence_ready"])
    a3 = result["A3"]
    require(a3["finding_status"] in ("configuration_claims_supported", "claim_contradicted", "needs_review") and a3["mode"] == "deterministic")
    a4 = result["A4"]
    refs = a4["citation_ids"]
    require(isinstance(refs, list) and len(refs) <= 6 and all(hex_id(r) for r in refs) and len(set(refs)) == len(refs))
    require(a4["requirement"] == "v5.0.0-11.4.1" and a4["status"] == "insufficient_evidence" and a4["review_required"] is True)
    assessment = a3["result"]
    claim_result = None
    if assessment is not None:
        require(assessment["commit"] == commit and assessment["mode"] == "deterministic" and assessment["model_attempts"] == 0 and assessment["review_required"] is True)
        require(assessment["status"] in ("paused", "in_flight", "claims_supported", "claim_contradicted", "needs_review"))
        require(type(assessment["decision_steps"]) is int and 0 <= assessment["decision_steps"] <= 2)
        claims = {}
        for tool, claim in assessment["claims"].items():
            require(tool in ("verify_resource", "verify_flow") and claim["status"] in ("supported", "contradicted", "insufficient_evidence"))
            citations = claim["citation_ids"]
            require(isinstance(citations, list) and all(hex_id(r) and r in refs for r in citations))
            claims[tool] = {"status": claim["status"], "citation_ids": citations}
        events = []
        require(len(assessment["events"]) <= 8)
        for event in assessment["events"]:
            kind = event["event"]
            require(kind in ("decision_reserved", "decision_unavailable_or_invalid", "review_requested", "tool_selected", "tool_result"))
            item = {"event": kind}
            if kind == "decision_reserved":
                require(type(event["step"]) is int and 1 <= event["step"] <= 2)
                item["step"] = event["step"]
            if kind in ("tool_selected", "tool_result"):
                require(event["tool"] in ("verify_resource", "verify_flow"))
                item["tool"] = event["tool"]
            if kind == "tool_result":
                require(event["tool"] in claims and event["status"] == claims[event["tool"]]["status"])
                item["status"] = event["status"]
            events.append(item)
        claim_result = {k: assessment[k] for k in ("commit", "mode", "model_attempts", "review_required", "status", "decision_steps")}
        claim_result.update(claims=claims, events=events)
    statuses = {k: v["status"] for k, v in (claim_result or {}).get("claims", {}).items()}
    expected = "needs_review"
    if "contradicted" in statuses.values():
        expected = "claim_contradicted"
    elif claim_result and claim_result["status"] == "claims_supported" and statuses == {"verify_resource": "supported", "verify_flow": "supported"} and all(c["citation_ids"] for c in claim_result["claims"].values()):
        expected = "configuration_claims_supported"
    require(a3["finding_status"] == expected)
    return {"schema": SCHEMA, "repository": repository, "execution_id": execution_id, "commit": commit,
            "mode": result["mode"], "model_attempts": 0, "fresh_scanner_runs": 0, "review_required": True,
            "configuration_input": "archived_binding", "A1": scanner, "A2": {"groups": groups},
            "A3": {"mode": "deterministic", "finding_status": expected, "result": claim_result},
            "A4": {"requirement": a4["requirement"], "status": "insufficient_evidence", "review_required": True, "citation_ids": sorted(refs)}}


def build_handoff(repository, execution_id, result):
    payload = project(repository, execution_id, result)
    raw = canonical(payload)
    require(len(raw) <= MAX_BYTES)
    return {"payload": payload, "sha256": hashlib.sha256(raw).hexdigest()}


def verify_handoff(envelope, repository, commit, execution_id):
    """Validate structure, scope and content digest, not truth or authorization."""
    try:
        require(set(envelope) == {"payload", "sha256"})
        payload = envelope["payload"]
        require(payload["commit"] == commit)
        require(build_handoff(repository, execution_id, payload) == envelope)
        return payload
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise ValueError("Invalid workflow handoff") from exc
