"""Replay archived real scanner findings against the pinned public source tree.

No fresh scans, model requests, benchmark labels or target code execution.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.review import read_scan
from app.scanner_investigation import ScanScope, investigate_observation

PIN = "cf1a3e951c25e07dee587d5d6f5474f22f81928c"
SOURCE = "src/main/java/org/owasp/benchmark/testcode/"
ARTIFACTS = {
    "semgrep": ("fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4", "weak-java-digest"),
    "pmd": ("651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de", "WeakDigestLiteral"),
}


def replay(checkout):
    paths = {name: SOURCE + name for name in
             (ROOT / "benchmark/planner/development-files.txt").read_text().splitlines()}
    observations = []
    for tool, (digest, rule) in ARTIFACTS.items():
        artifact = ROOT / "docs/research/r0" / f"head-{tool}.sarif"
        rows, receipt = read_scan(artifact)
        if receipt["sha256"] != digest or receipt["issues"]:
            raise ValueError(f"Archived {tool} artifact failed verification")
        scope = ScanScope(PIN, tool, digest, paths)
        selected = [row for row in rows if row["rule"].rsplit(".", 1)[-1] == rule]
        if not selected:
            raise ValueError(f"No archived {tool} digest observations")
        for row in selected:
            run = investigate_observation(checkout, scope, artifact, row["source_ref"], row["location_index"])
            citation = run["evidence"].get("scanner-location")
            observations.append({**run["observation"], "status": run["status"],
                                 "reason": run["reason"], "citation_id": citation["id"] if citation else None})
    return {"commit": PIN, "mode": "archived_scanner_replay", "model_requests": 0,
            "fresh_scanner_runs": 0, "review_required": True,
            "observations": len(observations),
            "evidence_ready": sum(r["status"] == "evidence_ready" for r in observations),
            "results": observations}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    result = replay(parser.parse_args().checkout)
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["evidence_ready"] == result["observations"] else 2)
