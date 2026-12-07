"""Fresh configuration follow-up on the pinned public OWASP development scope."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.fresh_config import resolve_revision

PIN = "cf1a3e951c25e07dee587d5d6f5474f22f81928c"
SOURCE = "src/main/java/org/owasp/benchmark/testcode/"
RESOURCE_ROOT = "src/main/resources"
RESOURCES = [RESOURCE_ROOT + "/benchmark.properties"]

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paths = [SOURCE + name for name in (ROOT / "benchmark/planner/development-files.txt").read_text().splitlines()]
    result = resolve_revision(args.checkout, PIN, paths, RESOURCE_ROOT, RESOURCES)
    with args.output.open("x") as out:
        json.dump(result, out, indent=2)
    summary = {k: v for k, v in result.items() if k not in ("discovery", "investigations")}
    summary["discovery_counts"] = result["discovery"]["counts"]
    summary["supported_classifications"] = dict(Counter(
        r["binding"]["analyzer_classification"] for r in result["investigations"]
        if r["status"] == "configuration_claims_supported"))
    summary["locations"] = [
        {k: r[k] for k in ("path", "line", "status", "reason")}
        for r in result["investigations"]]
    print(json.dumps(summary, indent=2))
    sys.exit(0 if result["discovery"]["discovered"] and result["analyzer_status"] in ("completed", "not_needed") else 2)
