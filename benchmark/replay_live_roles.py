"""Consume actual deterministic A1 planner receipts in the four-role control."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

from replay_config_investigations import ROOT, PIN, RECORD, SOURCE, RESOURCE, git
from app.claim_agent import advance_claims
from app.config_investigation import ConfigScope, investigate_binding
from app.java_flow_claims import compiled_verifier
from app.live_receipts import validate_receipts
from app.review import read_scan
from app.role_workflow import coordinate
from app.scanner_investigation import ScanScope, investigate_observation

sys.path.insert(0, str(ROOT / "benchmark/planner"))
import run as planner

RULES = {"semgrep": "weak-java-digest", "pmd": "WeakDigestLiteral"}


def replay_receipts(checkout, folder):
    state = json.loads((folder / "checkpoint.json").read_text())
    artifacts, attempts = validate_receipts(folder, state, planner.contract("deterministic", None),
                                            lambda path: read_scan(path)[1])
    paths = {name: SOURCE + name for name in planner.FILES.read_text().splitlines()}
    results = []
    for tool, artifact in artifacts.items():
        rows, receipt = read_scan(artifact)
        expected = next(event["receipt"] for event in state["events"] if event["artifact"] == artifact.name)
        if receipt != expected:
            raise ValueError("Scanner artifact changed after receipt validation")
        scope = ScanScope(PIN, tool, expected["sha256"], paths)
        for row in rows:
            if row["rule"].rsplit(".", 1)[-1] != RULES[tool]:
                continue
            run = investigate_observation(checkout, scope, artifact, row["source_ref"], row["location_index"])
            citation = run["evidence"].get("scanner-location")
            results.append({**run["observation"], "status": run["status"], "reason": run["reason"],
                            "citation_id": citation["id"] if citation else None})
    return {"commit": PIN, "mode": "live_scanner_receipt_replay", "receipt_status": "validated",
            "execution_attempts": attempts, "fresh_scanner_runs": 0, "observations": len(results),
            "evidence_ready": sum(r["status"] == "evidence_ready" for r in results), "results": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("scanner_state", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("--row", type=int, default=0)
    args = parser.parse_args()
    scan = replay_receipts(args.checkout, args.scanner_state)
    raw = git(ROOT, "cat-file", "blob", RECORD + ":docs/research/config-snapshot/bindings.tsv")
    paths = frozenset(p for p in git(args.checkout, "ls-tree", "-r", "--name-only", "-z", PIN, "--", SOURCE)
                      .decode("utf-8").split("\0") if p.startswith(SOURCE) and p.endswith(".java"))
    scope = ConfigScope(PIN, hashlib.sha256(raw).hexdigest(), paths, {RESOURCE: (1, 7)})
    with tempfile.TemporaryDirectory() as tmp, compiled_verifier() as command:
        artifact = Path(tmp) / "bindings.tsv"
        artifact.write_bytes(raw)
        investigation = investigate_binding(args.checkout, scope, artifact, args.row)
        def advance():
            return advance_claims(args.database, f"live-{args.row}", "OWASP-Benchmark/BenchmarkJava",
                                  args.checkout, investigation, "src/main/resources", command)
        result = coordinate(scan, investigation, advance)
    print(json.dumps({"mode": result["mode"], "commit": PIN, "A1": result["A1"],
                      "A2": {k: v for k, v in result["A2"].items() if k != "groups"},
                      "A3": {"finding_status": result["A3"]["finding_status"],
                             "status": (result["A3"]["result"] or {}).get("status")},
                      "A4": result["A4"], "configuration_input": "archived_binding",
                      "fresh_scanner_runs_in_replay": 0, "model_attempts": 0, "review_required": True}, indent=2))


if __name__ == "__main__":
    main()
