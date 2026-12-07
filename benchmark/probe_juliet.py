"""Prepare a fresh Juliet CWE-328 scanner probe using unchanged pinned rules.

No target compilation, execution, model calls or accuracy scores.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "benchmark/planner"))
import run as planner
from app.benchmark_preflight import check_images
from app.juliet_cohort import stage, ARCHIVE_SHA256
from app.live_receipts import validate_receipts
from app.review import read_scan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    preflight = check_images(planner.IMAGES)
    if preflight["status"] != "ready":
        print(json.dumps(preflight, indent=2))
        return 2
    output = args.output.resolve()
    output.mkdir(mode=0o700, exist_ok=False)
    manifest = stage(args.archive, output / "source")
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2))
    contract = {"mode": "deterministic", "dataset": "Juliet Java 1.3 CWE-328",
                "archive_sha256": ARCHIVE_SHA256, "images": planner.IMAGES,
                "policy_hashes": {k: hashlib.sha256(p.read_bytes()).hexdigest()
                                  for k, p in planner.CONFIG.items()}}
    state = {"contract": contract, "status": "ready", "calls": 0, "events": [],
             "engines": dict.fromkeys(planner.IMAGES, "pending"),
             "attempts": dict.fromkeys(planner.IMAGES, 0)}
    for tool in planner.IMAGES:
        path = output / (tool + "-1.sarif")
        state["attempts"][tool] = 1
        receipt = planner.scan(tool, output / "source", path)
        state["events"].append({"kind": "scan", "engine": tool, "artifact": path.name, "receipt": receipt})
        state["engines"][tool] = "incomplete" if receipt["issues"] else "parsed"
        (output / "checkpoint.json").write_text(json.dumps(state, indent=2))
    state["status"] = "parsed" if all(v == "parsed" for v in state["engines"].values()) else "incomplete"
    (output / "checkpoint.json").write_text(json.dumps(state, indent=2))
    try:
        selected, attempts = validate_receipts(output, state, contract, lambda p: read_scan(p)[1])
    except ValueError as exc:
        print(json.dumps({"status": "incomplete", "reason": str(exc), "output": str(output)}, indent=2))
        return 2
    counts = {}
    for tool, artifact in selected.items():
        rows, receipt = read_scan(artifact)
        expected = next(e["receipt"] for e in state["events"] if e["artifact"] == artifact.name)
        if receipt != expected:
            raise ValueError("Artifact changed after validation")
        counts[tool] = {"observations": len(rows), "rules": dict(Counter(r["rule"] for r in rows))}
    result = {"status": "scanner_probe_complete", "files": len(manifest), "execution_attempts": attempts,
              "model_requests": 0, "scanner_observations": counts, "accuracy_scored": False,
              "output": str(output)}
    (output / "summary.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
