"""Read-only comparison of a hosted A3 receipt and the paired local control.

This measures claim-verification coverage, not vulnerability accuracy.
Both records are trusted local experiment artifacts, not attestations.
"""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from app.hosted_receipt_schema import canonical, verify_hosted

TOOLS = ("verify_resource", "verify_flow")
STATUSES = ("supported", "contradicted", "insufficient_evidence")


def require(condition):
    if not condition:
        raise ValueError("Paired A3 experiment mismatch")


def compare(envelope, contract, control):
    hosted = verify_hosted(envelope)
    require(hosted["policy_id"] == "evidence-first-v2")
    require(contract["mode"] == control["mode"] == "deterministic")
    require(contract["policy_id"] == "local-v1")
    require(contract["repository"] == hosted["repository"])
    require(contract["input"] == hosted["input_sha256"])
    require(hashlib.sha256(canonical(contract["hashes"])).hexdigest() ==
            hosted["runtime_sha256"])
    require(control["commit"] == hosted["commit"])
    require(control["review_required"] is True)
    require(contract["model"] is None and contract["budget"] is None)
    require(all(type(control[k]) is int and control[k] == 0
                for k in ("model_attempts", "model_responses")))
    require(re.fullmatch(r"hosted-[0-9]+", hosted["run_id"]) is not None)
    require(control["run_id"] == hosted["run_id"].replace("hosted-", "deterministic-", 1))
    require(type(control["decision_steps"]) is int and control["decision_steps"] == 2)
    claims = control["claims"]
    require(isinstance(claims, dict) and set(claims) == set(TOOLS))
    trace = []
    for index, tool in enumerate(TOOLS, 1):
        claim = claims[tool]
        status = claim["status"]
        refs = claim["citation_ids"]
        require(claim["review_required"] is True and status in STATUSES)
        require(isinstance(refs, list) and len(refs) <= 6 and
                all(isinstance(ref, str) and ref in hosted["subject"]["citation_ids"]
                    for ref in refs))
        require(status != "supported" or bool(refs))
        trace.extend([{"step": index, "event": "decision_reserved"},
                      {"event": "tool_selected", "tool": tool},
                      {"event": "tool_result", "tool": tool, "status": status}])
    require(canonical(control["events"]) == canonical(trace))
    expected = ("claim_contradicted" if any(c["status"] == "contradicted" for c in claims.values())
                else "claims_supported" if all(c["status"] == "supported" for c in claims.values())
                else "needs_review")
    require(control["status"] == expected)

    def metrics(claims, status, attempts, responses, tokens):
        counts = {key: sum(c["status"] == key for c in claims.values()) for key in STATUSES}
        return {"status": status, "model_attempts": attempts, "model_responses": responses,
                "total_tokens": tokens, "tool_executions": len(claims),
                "required_verifiers": len(TOOLS), "unexecuted_verifiers": len(TOOLS) - len(claims),
                "claim_status_counts": counts, "review_required": True}

    return {"schema": "appsec.claim-comparison.v1", "repository": hosted["repository"],
            "commit": hosted["commit"], "subject": hosted["subject"],
            "input_sha256": hosted["input_sha256"], "runtime_sha256": hosted["runtime_sha256"],
            "hosted_receipt_sha256": envelope["sha256"],
            "control_trace_sha256": hashlib.sha256(canonical(control["events"])).hexdigest(),
            "hosted": dict(metrics(hosted["claims"], hosted["status"], hosted["model_attempts"],
                                   hosted["model_responses"], hosted["usage"]["total_tokens"]),
                           provider=hosted["provider"], model=hosted["model"],
                           policy_id=hosted["policy_id"], action=hosted["selected_action"]),
            "control": dict(metrics(claims, control["status"], 0, 0, 0), policy_id="local-v1"),
            "scope": "single_public_development_case", "review_required": True,
            "limitations": ["trusted_local_artifacts_not_attestation",
                            "verification_coverage_not_detection_accuracy",
                            "no_exploitability_or_compliance_verdict",
                            "not_a_held_out_benchmark"]}


def read_comparison(receipt_path, control_db):
    with Path(receipt_path).open("rb") as stream:
        raw = stream.read(32769)
    require(len(raw) <= 32768)
    envelope = json.loads(raw)
    hosted = verify_hosted(envelope)
    require(re.fullmatch(r"hosted-[0-9]+", hosted["run_id"]) is not None)
    run_id = hosted["run_id"].replace("hosted-", "deterministic-", 1)
    path = Path(control_db).resolve(strict=True)
    require(path.is_file())
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        row = db.execute("SELECT contract,state FROM claim_runs WHERE id=?", (run_id,)).fetchone()
    require(row is not None)
    contract, control = map(json.loads, row)
    return compare(envelope, contract, control)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("control_db", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = read_comparison(args.receipt, args.control_db)
    with args.output.open("x") as out:
        json.dump(result, out, indent=2, allow_nan=False)
        out.write("\n")
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
