"""Replay recorded Java configuration bindings against the pinned public Git tree."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.config_investigation import ConfigBindingError, ConfigScope, investigate_binding

PIN = "cf1a3e951c25e07dee587d5d6f5474f22f81928c"
RECORD = "e99fa843179ec54859f3b9397170bbadb3833fd8"
SOURCE = "src/main/java/org/owasp/benchmark/testcode/"
RESOURCE = "src/main/resources/benchmark.properties"


def git(checkout, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(checkout), *args], timeout=30)


def replay(checkout):
    # The artifact comes from a known committed record, not the mutable worktree.
    raw = git(ROOT, "cat-file", "blob", RECORD + ":docs/research/config-snapshot/bindings.tsv")
    sources = frozenset(p for p in git(checkout, "ls-tree", "-r", "--name-only", "-z", PIN, "--", SOURCE)
                        .decode("utf-8").split("\0") if p.startswith(SOURCE) and p.endswith(".java"))
    scope = ConfigScope(PIN, hashlib.sha256(raw).hexdigest(), sources, {RESOURCE: (1, 7)})
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        artifact = Path(tmp) / "bindings.tsv"
        artifact.write_bytes(raw)
        for i in range(len(raw.splitlines())):
            try:
                result = investigate_binding(checkout, scope, artifact, i)
            except ConfigBindingError as exc:
                results.append({"row": i, "status": "needs_review", "reason": str(exc)})
                continue
            results.append({"row": i, "status": result["status"], "reason": result["reason"],
                            "binding": result["binding"],
                            "citation_ids": [c["id"] for c in result["evidence"].values()]})
    return {"commit": PIN, "record": RECORD, "mode": "archived_configuration_replay",
            "model_requests": 0, "fresh_analyzer_runs": 0, "review_required": True,
            "observations": len(results), "status_counts": dict(Counter(r["status"] for r in results)),
            "classification_counts": dict(Counter(r["binding"]["analyzer_classification"]
                                                 for r in results if "binding" in r)),
            "unavailable": [r for r in results if r["status"] != "evidence_ready"],
            "results": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--output", type=Path, help="Write full evidence IDs and results to a new file")
    args = parser.parse_args()
    result = replay(args.checkout)
    if args.output:
        with args.output.open("x") as stream:
            json.dump(result, stream, indent=2)
    print(json.dumps({k: v for k, v in result.items() if k != "results"}, indent=2))
    sys.exit(0 if result["observations"] and not result["unavailable"] else 2)
