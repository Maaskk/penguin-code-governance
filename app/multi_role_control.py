"""Durable multi-case A1-A4 local integration control.

Archive ingestion, exact-location candidate correlation, bounded verification,
and unresolved review questions. These are deterministic roles, not autonomous
agents. No provider calls, live scanner execution or automatic verdicts.
"""
from collections import Counter
import re

from .durable_workflow import advance
from .role_workflow import correlate
from .digest_purpose import KINDS as USE_KINDS
from .digest_destination import KINDS as RECEIVER_KINDS

ROLES = ("A1", "A2", "A3", "A4")
STATUSES = {"supported", "contradicted", "insufficient_evidence"}
GATES = {"baseline_supported", "baseline_contradicted", "baseline_unresolved",
         "outside_weak_digest_scope"}
HEX = re.compile(r"[0-9a-f]{64}")


def require(ok):
    if not ok:
        raise ValueError("Invalid multi-role handoff")


def valid_ref(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def ingest(scan, commit):
    require(scan["commit"] == commit and scan["mode"] == "archived_scanner_replay")
    require(scan["fresh_scanner_runs"] == 0 and scan["model_requests"] == 0)
    rows = scan["results"]
    require(isinstance(rows, list) and len(rows) <= 1000)
    require(scan["observations"] == len(rows))
    for r in rows:
        require(r["status"] in {"evidence_ready", "needs_review"})
        require(r["status"] != "evidence_ready" or valid_ref(r["citation_id"]))
    require(scan["evidence_ready"] == sum(r["status"] == "evidence_ready" for r in rows))
    return {"role": "A1", "commit": commit, "origin": "archived_scanner_replay",
            "observations": rows, "counts": {"observations": len(rows),
                                             "evidence_ready": scan["evidence_ready"]}}


def associate_cases(a1, cases, commit):
    require(a1["role"] == "A1" and a1["commit"] == commit)
    groups = correlate(a1["observations"])
    require(sum(len(g["observations"]) for g in groups) == a1["counts"]["observations"])
    links, seen = [], set()
    for case in cases:
        row, path, line = case["row"], case["source"], case["sink_line"]
        require(type(row) is int and row >= 0 and row not in seen)
        require(isinstance(path, str) and type(line) is int and line > 0)
        seen.add(row)
        matches = []
        for group in groups:
            for obs in group["observations"]:
                if obs["source_path"] == path and obs["line"] == line:
                    matches.append({"tool": obs["tool"], "source_ref": obs["source_ref"],
                                    "location_index": obs["location_index"],
                                    "status": obs["status"], "citation_id": obs["citation_id"]})
        links.append({"case": case, "matches": matches,
                      "relationship": "candidate_same_location" if matches else "no_archived_match"})
    return {"role": "A2", "commit": commit, "groups": groups, "cases": links,
            "relationship_counts": dict(Counter(x["relationship"] for x in links)),
            "limitations": ["location_match_not_semantic_equivalence",
                            "missing_archived_match_not_clean_scan"]}


def project_context(case, context, commit):
    """Retain bounded facts and citation IDs, not source excerpts."""
    require(context["commit"] == commit and context["mode"] == "deterministic_destination_control")
    require(context["model_attempts"] == context["model_responses"] == 0)
    require(context["review_required"] is True and context["A4"]["status"] == "insufficient_evidence")
    facts = context["facts"]
    require(set(facts) == {"resource_claim", "flow_claim", "baseline_gate", "digest_use",
                          "security_purpose", "write_receiver"})
    require(facts["resource_claim"] in STATUSES and facts["flow_claim"] in STATUSES)
    require(facts["baseline_gate"] in GATES and facts["security_purpose"] == "unresolved")
    require(facts["digest_use"] in USE_KINDS | {"unknown", "not_examined"})
    require(facts["write_receiver"] in RECEIVER_KINDS | {"unknown", "not_examined"})
    base = context["baseline_context"]
    require(base["commit"] == commit and base["mode"] == "deterministic_baseline_context")
    claims = base["baseline"]
    require(set(claims) == {"verify_resource", "verify_flow"})
    refs = set()
    for tool, field in (("verify_resource", "resource_claim"), ("verify_flow", "flow_claim")):
        claim = claims[tool]
        require(claim["status"] == facts[field] and claim["review_required"] is True)
        ids = claim["citation_ids"]
        require(isinstance(ids, list) and all(valid_ref(r) for r in ids))
        require(claim["status"] != "supported" or bool(ids))
        refs.update(ids)
    expected_gate = ("baseline_contradicted" if "contradicted" in (facts["resource_claim"], facts["flow_claim"])
                     else "baseline_unresolved" if (facts["resource_claim"], facts["flow_claim"]) != ("supported", "supported")
                     else "baseline_supported" if claims["verify_resource"].get("resource_classification") == "weak_digest_candidate"
                     else "outside_weak_digest_scope")
    require(facts["baseline_gate"] == expected_gate)
    use = base["additional_evidence"]
    receiver = context["receiver_evidence"]
    require((use is not None) == (expected_gate == "baseline_supported"))
    require((receiver is not None) == (expected_gate == "baseline_supported" and facts["digest_use"] == "write_named_call_argument"))
    for observation, field, kinds in ((use, "digest_use", USE_KINDS),
                                       (receiver, "write_receiver", RECEIVER_KINDS)):
        if observation is None:
            require(facts[field] == "not_examined")
            continue
        require(observation["observation"] == facts[field] and observation["review_required"] is True)
        require(observation["status"] == ("syntactic_observation" if facts[field] in kinds else "insufficient_evidence"))
        citations = observation["citations"]
        require(isinstance(citations, list) and len(citations) <= 2)
        require(bool(citations) == (observation["status"] == "syntactic_observation"))
        for c in citations:
            require(valid_ref(c["id"]) and c["commit"] == commit and c["path"] == case["source"])
            refs.add(c["id"])
    if receiver and receiver["status"] == "syntactic_observation":
        require(receiver["citations"][-1]["id"] == use["citations"][-1]["id"])
    return {"row": case["row"], "status": "baseline_completed", "facts": facts,
            "citation_ids": sorted(refs), "optional_tool_attempts": int(receiver is not None),
            "review_required": True}


def investigate_cases(a2, commit, investigate):
    require(a2["role"] == "A2" and a2["commit"] == commit)
    results = []
    for link in a2["cases"]:
        case = link["case"]
        context = investigate(case)
        if context is None:
            results.append({"row": case["row"], "status": "baseline_unavailable",
                            "citation_ids": [], "optional_tool_attempts": 0,
                            "review_required": True})
        else:
            results.append(project_context(case, context, commit))
    return {"role": "A3", "commit": commit, "cases": results,
            "gate_counts": dict(Counter(r.get("facts", {}).get("baseline_gate", "baseline_unavailable") for r in results)),
            "optional_tool_attempts": sum(r["optional_tool_attempts"] for r in results),
            "model_attempts": 0}


def review_cases(a2, a3, commit):
    require(a2["role"] == "A2" and a3["role"] == "A3" and a2["commit"] == a3["commit"] == commit)
    require([x["case"]["row"] for x in a2["cases"]] == [x["row"] for x in a3["cases"]])
    items = []
    for link, result in zip(a2["cases"], a3["cases"]):
        gate = result.get("facts", {}).get("baseline_gate", "baseline_unavailable")
        if gate == "baseline_supported":
            question = "security_purpose_and_runtime_applicability"
            requirement = "v5.0.0-11.4.1"
        elif gate == "outside_weak_digest_scope":
            question = "outside_this_weak_digest_policy_not_compliance"
            requirement = None
        elif gate == "baseline_contradicted":
            question = "resolve_contradicted_claim"
            requirement = None
        else:
            question = "obtain_missing_baseline_evidence"
            requirement = None
        items.append({"row": result["row"], "source": link["case"]["source"],
                      "sink_line": link["case"]["sink_line"], "question": question,
                      "candidate_requirement": requirement, "status": "insufficient_evidence",
                      "citation_ids": result["citation_ids"],
                      "archived_relationship": link["relationship"], "review_required": True})
    return {"role": "A4", "commit": commit, "status": "insufficient_evidence",
            "items": items, "question_counts": dict(Counter(r["question"] for r in items)),
            "review_required": True}


def advance_roles(database, contract, cases, scan, investigate):
    """Persist one role result; trusted callbacks run only in their own stage."""
    require(contract["schema"] == "appsec.multi-role-control.v1")
    commit = contract["commit"]
    require(contract["cases"] == cases and 1 <= len(cases) <= 73)

    def execute(role, inputs):
        if role == "A1":
            return ingest(scan(), commit)
        if role == "A2":
            return associate_cases(inputs["A1"], cases, commit)
        if role == "A3":
            return investigate_cases(inputs["A2"], commit, investigate)
        if role == "A4":
            return review_cases(inputs["A2"], inputs["A3"], commit)
        raise ValueError("Unexpected role")

    return advance(database, contract, execute, stages=ROLES)
