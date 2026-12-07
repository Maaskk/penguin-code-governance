"""Replay a deterministic four-role integration control on archived public evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from replay_config_investigations import ROOT, PIN, RECORD, SOURCE, RESOURCE, git
from replay_investigations import replay as replay_scanners
from app.claim_agent import advance_claims
from app.config_investigation import ConfigScope, investigate_binding
from app.java_flow_claims import compiled_verifier
from app.role_workflow import coordinate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("--row", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    raw = git(ROOT, "cat-file", "blob", RECORD + ":docs/research/config-snapshot/bindings.tsv")
    sources = frozenset(p for p in git(args.checkout, "ls-tree", "-r", "--name-only", "-z", PIN, "--", SOURCE)
                        .decode("utf-8").split("\0") if p.startswith(SOURCE) and p.endswith(".java"))
    scope = ConfigScope(PIN, hashlib.sha256(raw).hexdigest(), sources, {RESOURCE: (1, 7)})
    scan = replay_scanners(args.checkout)
    with tempfile.TemporaryDirectory() as tmp, compiled_verifier() as command:
        artifact = Path(tmp) / "bindings.tsv"
        artifact.write_bytes(raw)
        investigation = investigate_binding(args.checkout, scope, artifact, args.row)
        def advance():
            return advance_claims(args.database, f"four-role-{args.row}", "OWASP-Benchmark/BenchmarkJava",
                                  args.checkout, investigation, "src/main/resources", command)
        result = coordinate(scan, investigation, advance)
    if args.output:
        with args.output.open("x") as stream:
            json.dump(result, stream, indent=2)
    print(json.dumps({"mode": result["mode"], "commit": result["commit"], "A1": result["A1"],
                      "A2": {k: v for k, v in result["A2"].items() if k != "groups"},
                      "A3": {"finding_status": result["A3"]["finding_status"],
                             "decision_status": (result["A3"]["result"] or {}).get("status"),
                             "decision_steps": (result["A3"]["result"] or {}).get("decision_steps", 0)},
                      "A4": result["A4"], "model_attempts": 0, "fresh_scanner_runs": 0,
                      "review_required": True}, indent=2))


if __name__ == "__main__":
    main()
