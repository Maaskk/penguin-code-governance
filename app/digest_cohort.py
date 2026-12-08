"""Frozen multi-case selection and offline budgeted policy replay.

No models, provider clients, target execution, or vulnerability labels.
The exhaustive receiver measurements are collected after plans are fixed.
Projected budgeted outcomes reuse those measurements, not fresh tool runs.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path

from .digest_purpose import KINDS as USE_KINDS
from .digest_destination import KINDS as RECEIVER_KINDS

SCHEMA = "appsec.digest-cohort.v1"
CLASSES = ("weak_digest_candidate", "outside_weak_list")
GATES = ("baseline_supported", "baseline_contradicted", "baseline_unresolved",
         "outside_weak_digest_scope")
STATUSES = ("supported", "contradicted", "insufficient_evidence")
BUDGET = 2


def require(ok):
    if not ok:
        raise ValueError("Invalid digest cohort contract")


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha256(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def parse_rows(raw):
    rows = []
    for i, line in enumerate(raw.decode("utf-8").splitlines()):
        fields = line.split("\t")
        require(len(fields) == 8 and fields[7] in CLASSES)
        require(fields[1].isdigit() and int(fields[1]) > 0)
        rows.append({"row": i, "source": fields[0], "sink_line": int(fields[1]),
                     "classification": fields[7]})
    return rows


def select_pilot(rows):
    require(len(rows) == 73 and rows[0]["classification"] == CLASSES[0])
    pilot = []
    for category in CLASSES:
        group = [r for r in rows[1:] if r["classification"] == category]
        require(len(group) >= 6)
        pilot.extend(group[((2*i+1)*len(group))//12] for i in range(6))
    return sorted(pilot, key=lambda row: row["row"])


def validate_manifest(manifest, raw):
    require(manifest["schema"] == SCHEMA)
    require(manifest["repository"] == "OWASP-Benchmark/BenchmarkJava")
    require(manifest["commit"] == "cf1a3e951c25e07dee587d5d6f5474f22f81928c")
    require(manifest["artifact_commit"] == "e99fa843179ec54859f3b9397170bbadb3833fd8")
    require(manifest["artifact_path"] == "docs/research/config-snapshot/bindings.tsv")
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    require(blob == manifest["artifact_blob"] == "e7ae06b5c6c635d1827c6ce12c12ab6cabeac225")
    require(manifest["split"] == "development_corpus_pilot_not_held_out")
    require(type(manifest["optional_tool_budget"]) is int and manifest["optional_tool_budget"] == BUDGET)
    rows = parse_rows(raw)
    require(type(manifest["corpus_rows"]) is int and manifest["corpus_rows"] == len(rows))
    require(canonical(manifest["development"]) == canonical([rows[0]]))
    require(canonical(manifest["pilot"]) == canonical(select_pilot(rows)))
    return manifest["pilot"]


def selector_view(records, budget=BUDGET):
    require(type(budget) is int and 0 <= budget <= BUDGET)
    candidates = []
    seen = set()
    for record in records:
        row = record["row"]
        require(type(row) is int and 0 <= row < 73 and row not in seen)
        seen.add(row)
        if record["status"] != "baseline_completed":
            require(record["status"] == "baseline_unavailable")
            continue
        facts = record["facts"]
        require(set(facts) == {"resource_claim", "flow_claim", "baseline_gate",
                              "digest_use", "security_purpose"})
        require(facts["resource_claim"] in STATUSES and facts["flow_claim"] in STATUSES)
        require(facts["baseline_gate"] in GATES and facts["security_purpose"] == "unresolved")
        require(facts["digest_use"] in USE_KINDS | {"unknown", "not_examined"})
        if facts["baseline_gate"] == "baseline_supported":
            require(facts["resource_claim"] == facts["flow_claim"] == "supported")
            require(facts["digest_use"] != "not_examined")
        else:
            require(facts["digest_use"] == "not_examined")
        if facts["baseline_gate"] == "baseline_supported" and facts["digest_use"] == "write_named_call_argument":
            candidates.append({"case_id": f"case-{row:03d}", "tool": "inspect_write_receiver",
                               "open_question": "receiver_constructor_unexamined",
                               "resource_claim": facts["resource_claim"], "flow_claim": facts["flow_claim"],
                               "digest_use": facts["digest_use"]})
    return {"schema": "appsec.digest-selector-view.v1", "budget": budget,
            "candidates": sorted(candidates, key=lambda item: item["case_id"]),
            "abstention_allowed": True}


def choose_plan(view, *, strategy="ordered_control", choose=None):
    """Trusted fixture hook, not a model adapter. No arbitrary tool or path."""
    require(strategy in ("ordered_control", "scripted_fixture"))
    require((choose is not None) == (strategy == "scripted_fixture"))
    allowed = [c["case_id"] for c in view["candidates"]]
    budget = view["budget"]
    require(type(budget) is int and 0 <= budget <= BUDGET)
    if strategy == "ordered_control":
        selected = allowed[:budget]
    else:
        # Copy the view so the callback cannot mutate the validated plan inputs.
        selected = choose(json.loads(canonical(view)))
    require(isinstance(selected, list) and len(selected) <= budget)
    require(all(isinstance(x, str) and x in allowed for x in selected))
    require(len(selected) == len(set(selected)))
    return {"strategy": strategy, "selected": selected, "budget": budget,
            "eligible": len(allowed), "model_attempts": 0,
            "decision_origin": "local_policy" if choose is None else "scripted_fixture"}


def project_plan(plan, measurements):
    """Counterfactual policy replay of real exhaustive control results."""
    selected = plan["selected"]
    require(all(x in measurements for x in selected))
    observed = [measurements[x]["observation"] for x in selected]
    require(all(v in RECEIVER_KINDS | {"unknown"} for v in observed))
    supported = sum(v in RECEIVER_KINDS for v in observed)
    return dict(plan, execution_mode="projection_from_exhaustive_control",
                projected_tool_executions=len(selected),
                projected_new_receiver_observations=supported,
                projected_unresolved=len(selected)-supported,
                unselected_eligible=plan["eligible"]-len(selected),
                unused_budget=plan["budget"]-len(selected), review_required=True)


def summarize(records, view, measurements, plans):
    expected = {c["case_id"] for c in view["candidates"]}
    require(set(measurements) == expected)
    require(all(m["observation"] in RECEIVER_KINDS | {"unknown"} for m in measurements.values()))
    counts = Counter(r.get("facts", {}).get("baseline_gate", "baseline_unavailable") for r in records)
    return {"cases": len(records), "baseline_gate_counts": dict(counts),
            "eligible_optional_cases": len(expected),
            "actual_optional_tool_attempts": len(measurements),
            "actual_receiver_observation_counts": dict(Counter(m["observation"] for m in measurements.values())),
            "policy_projections": [project_plan(p, measurements) for p in plans],
            "model_attempts": 0, "review_required": True}
