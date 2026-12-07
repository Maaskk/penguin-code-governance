"""Coordinate trusted archived scanner evidence and one configuration investigation.

A deterministic integration control, not four autonomous agents or a release gate.
"""
from collections import Counter, defaultdict
import re

HASH_RULES = {("semgrep", "weak-java-digest"), ("pmd", "WeakDigestLiteral")}


def correlate(observations):
    """Group only candidate shared citations; retain every raw observation."""
    grouped = defaultdict(list)
    identities = set()
    for row in observations:
        identity = (row["tool"], row["source_ref"], row["location_index"])
        if identity in identities:
            raise ValueError("Duplicate raw observation identity")
        identities.add(identity)
        rule = row["rule"].rsplit(".", 1)[-1]
        citation = row.get("citation_id")
        if (row["status"] == "evidence_ready" and isinstance(citation, str) and
                re.fullmatch(r"[0-9a-f]{64}", citation) and
                (row["tool"], rule) in HASH_RULES):
            key = (row["source_path"], row["line"], citation)
        else:
            key = ("unresolved", *identity)
        grouped[key].append(row)
    groups = []
    for rows in grouped.values():
        if len({r["tool"] for r in rows}) != len(rows):
            groups.extend({"relationship": "ambiguous_same_engine", "observations": [r],
                           "severity_conflict": False} for r in rows)
        else:
            groups.append({"relationship": "candidate_shared_location" if len(rows) > 1 else "single_observation",
                           "observations": rows,
                           "severity_conflict": len({r["severity"] for r in rows}) > 1})
    return groups


def coordinate(scan, investigation, advance):
    """A1/A2 archived evidence -> A3 durable tools -> A4 unassessed ASVS.

    Inputs and callback are trusted local adapter outputs. No model has access
    to the coordinator or its storage. Only A3 can make tool decisions.
    """
    if scan["commit"] != investigation["commit"]:
        raise ValueError("Cross-commit handoff rejected")
    live = scan["mode"] == "live_scanner_receipt_replay"
    if live:
        if scan.get("execution_attempts") not in (2, 3, 4) or scan.get("receipt_status") != "validated":
            raise ValueError("Expected validated live scanner receipts")
    elif scan["mode"] != "archived_scanner_replay" or scan["fresh_scanner_runs"] != 0:
        raise ValueError("Expected archived scanner evidence")
    observations = scan["results"]
    verified = sum(r["status"] == "evidence_ready" for r in observations)
    if scan["observations"] != len(observations) or scan["evidence_ready"] != verified:
        raise ValueError("Scanner evidence totals disagree")
    groups = correlate(observations)
    binding = investigation["binding"]
    related = [r for r in observations if r["source_path"] == binding["source"] and
               r["line"] == binding["sink_line"] and r["status"] == "evidence_ready"]
    assessment = None
    if investigation["status"] == "evidence_ready":
        for _ in range(2):
            assessment = advance()
            if assessment["commit"] != investigation["commit"]:
                raise ValueError("A3 commit mismatch")
            if assessment["mode"] != "deterministic" or assessment["model_attempts"] != 0:
                raise ValueError("Expected deterministic A3 control")
            if assessment["status"] != "paused":
                break
    claims = assessment["claims"] if assessment else {}
    statuses = {k: v["status"] for k, v in claims.items()}
    refs = {c["id"] for c in investigation["evidence"].values()}
    if any(ref not in refs for claim in claims.values() for ref in claim.get("citation_ids", [])):
        raise ValueError("A3 citation outside investigation handoff")
    # Claim support is a necessary but not sufficient condition for a security verdict.
    if "contradicted" in statuses.values():
        finding = "claim_contradicted"
    elif (assessment and assessment["status"] == "claims_supported" and
          statuses == {"verify_resource": "supported", "verify_flow": "supported"} and
          all(c.get("citation_ids") for c in claims.values())):
        finding = "configuration_claims_supported"
    else:
        finding = "needs_review"
    return {"mode": "deterministic_four_role_control", "commit": scan["commit"],
            "review_required": True, "fresh_scanner_runs": 0, "model_attempts": 0,
            "A1": {"mode": "live_receipt_ingestion" if live else "archive_ingestion", "observations": len(observations),
                   "evidence_ready": verified, "coverage": "pinned_development_digest_observations_only" if live else "archived_digest_observations_only",
                   **({"execution_attempts": scan["execution_attempts"]} if live else {})},
            "A2": {"groups": groups, "relationship_counts": dict(Counter(g["relationship"] for g in groups)),
                   "related_observation_refs": [r["source_ref"] for r in related]},
            "A3": {"mode": "deterministic", "result": assessment, "finding_status": finding,
                   "binding": binding},
            "A4": {"requirement": "v5.0.0-11.4.1", "status": "insufficient_evidence",
                   "question": "Does this digest serve a cryptographic security property at runtime?",
                   "citation_ids": sorted(refs), "review_required": True}}
