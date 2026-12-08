"""Offline frozen pilot; measure all eligible receiver probes once.

Plans are fixed before optional tool execution. No model calls.
"""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from replay_config_investigations import ROOT, PIN, RECORD, SOURCE, RESOURCE, git
from app.config_investigation import ConfigBindingError, ConfigScope, investigate_binding
from app.digest_purpose import baseline_context, compiled_use_probe
from app.digest_destination import compiled_receiver_probe, inspect_write_receiver
from app.java_flow_claims import compiled_verifier
from app.digest_cohort import (validate_manifest, selector_view, choose_plan,
                               summarize, sha256)


def replay(checkout):
    path = "docs/research/config-snapshot/bindings.tsv"
    raw = git(ROOT, "cat-file", "blob", RECORD + ":" + path)
    manifest = json.loads((ROOT/"docs/research/digest-cohort-v1.json").read_text())
    pilot = validate_manifest(manifest, raw)
    sources = frozenset(p for p in git(checkout, "ls-tree", "-r", "--name-only", "-z", PIN,
                                      "--", SOURCE).decode("utf-8").split("\0")
                        if p.startswith(SOURCE) and p.endswith(".java"))
    scope = ConfigScope(PIN, hashlib.sha256(raw).hexdigest(), sources, {RESOURCE: (1,7)})
    records, contexts, investigations, measurements = [], {}, {}, {}
    with tempfile.TemporaryDirectory() as tmp, compiled_verifier() as flow, compiled_use_probe() as use, compiled_receiver_probe() as receiver:
        artifact = Path(tmp)/"bindings.tsv"
        artifact.write_bytes(raw)
        for case in pilot:
            row = case["row"]
            case_id = f"case-{row:03d}"
            record = dict(case, status="baseline_unavailable")
            try:
                inv = investigate_binding(checkout, scope, artifact, row)
            except ConfigBindingError:
                record["reason"] = "binding_rejected"
                records.append(record)
                continue
            if inv["status"] != "evidence_ready":
                record["reason"] = "source_evidence_unavailable"
                records.append(record)
                continue
            context = baseline_context(checkout, inv, "src/main/resources", flow, use)
            record.update(status="baseline_completed", facts=context["facts"],
                          baseline_citation_ids=sorted({ref for claim in context["baseline"].values()
                                                       for ref in claim["citation_ids"]}),
                          digest_use_citation_ids=[c["id"] for c in
                                                   (context["additional_evidence"] or {}).get("citations", [])])
            records.append(record)
            investigations[case_id], contexts[case_id] = inv, context
        view = selector_view(records)
        plans = [choose_plan(view),
                 choose_plan(view, strategy="scripted_fixture",
                             choose=lambda v: [c["case_id"] for c in
                                               reversed(v["candidates"])][:v["budget"]]),
                 choose_plan(view, strategy="scripted_fixture", choose=lambda v: [])]
        plans[1]["fixture"] = "reverse_order"
        plans[2]["fixture"] = "abstain"
        plan_sha = sha256(plans)
        for candidate in view["candidates"]:
            key = candidate["case_id"]
            result = inspect_write_receiver(checkout, investigations[key], receiver)
            if result["status"] == "syntactic_observation":
                if result["citations"][-1]["id"] != contexts[key]["additional_evidence"]["citations"][-1]["id"]:
                    result = {"status": "insufficient_evidence", "observation": "unknown",
                              "citations": []}
            measurements[key] = {"observation": result["observation"], "status": result["status"],
                                 "citation_ids": [c["id"] for c in result["citations"]]}
    return {"schema": "appsec.digest-cohort-report.v1", "commit": PIN, "record": RECORD,
            "manifest_sha256": sha256(manifest), "selection_view_sha256": sha256(view),
            "plans_sha256": plan_sha, "scope": manifest["split"],
            "records": records, "selector_view": view, "measurements": measurements,
            "summary": summarize(records, view, measurements, plans),
            "limitations": ["development_corpus_not_held_out", "no_independent_purpose_labels",
                            "syntax_observations_not_vulnerability_accuracy",
                            "budgeted_policy_replay_not_live_budgeted_execution",
                            "fixture_decisions_not_model_inference"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output already exists")
    result = replay(args.checkout)
    with args.output.open("x") as out:
        json.dump(result, out, indent=2, allow_nan=False)
        out.write("\n")
    print(json.dumps({k: result[k] for k in ("schema", "commit", "scope",
                    "manifest_sha256", "summary", "limitations")}, indent=2))


if __name__ == "__main__":
    main()
