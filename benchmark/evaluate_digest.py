"""Reproduce the frozen Juliet baseline and evaluate a separate AST detector."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.digest_discovery import discover
from app.location_eval import index_oracle, score

ORACLE_SHA256 = "a859baf666417711d9b6302d22cf03a177374262467d995782031e0868f2f759"
RULES = {"semgrep": "weak-java-digest", "pmd": "WeakDigestLiteral"}
ARCHIVE = "d985f4177c2bcd7b03455a05c1c8f2e755f55c9eb250accd052f05f877347e60"
POLICY = {"semgrep": "ec6a04449cf3a6abbcbee3613d6c7e45f7ac7cea0d1d8db90f7603f51b8c5a0f",
          "pmd": "1b5d1fac4f490ad026343ad8df40b1d63ff2a237ec17d696706e5beeb809890a"}
IMAGES = {"semgrep": "semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8",
          "pmd": "pmdcode/pmd@sha256:bafb2fb0fd8754e4fd197aea46265ad623fd4fb2341aa788144f64edfbe3d30e"}


def baseline(folder):
    state = json.loads((folder / "checkpoint.json").read_text())
    contract = {"mode": "deterministic", "dataset": "Juliet Java 1.3 CWE-328", "archive_sha256": ARCHIVE,
                "images": IMAGES, "policy_hashes": POLICY}
    if (state["contract"] != contract or state["status"] != "parsed" or state["calls"] != 0 or
            state["attempts"] != dict.fromkeys(RULES, 1) or state["engines"] != dict.fromkeys(RULES, "parsed") or
            len(state["events"]) != 2):
        raise ValueError("Unexpected baseline execution contract")
    result = {}
    for event in state["events"]:
        tool = event["engine"]
        if tool not in RULES or tool in result or event["kind"] != "scan" or event["artifact"] != f"{tool}-1.sarif":
            raise ValueError("Unexpected baseline event")
        artifact = folder / event["artifact"]
        with artifact.open("rb") as stream:
            raw = stream.read(32 * 1024 * 1024 + 1)
        receipt = event["receipt"]
        if (len(raw) > 32 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != receipt["sha256"] or
                receipt["issues"] or artifact.with_suffix(".exitcode").read_text().strip() != "0"):
            raise ValueError("Baseline receipt mismatch")
        doc = json.loads(raw)
        rows = []
        count = 0
        if doc["version"] != "2.1.0" or not doc["runs"]:
            raise ValueError("Missing SARIF runs")
        for run in doc["runs"]:
            if not run.get("invocations") or run.get("externalPropertyFileReferences"):
                raise ValueError("Incomplete SARIF invocation")
            for inv in run["invocations"]:
                if inv.get("executionSuccessful") is not True or any(
                        n.get("level", "warning") in ("warning", "error")
                        for k in ("toolExecutionNotifications", "toolConfigurationNotifications") for n in inv.get(k, [])):
                    raise ValueError("Unsuccessful SARIF invocation")
            for finding in run["results"]:
                count += 1
                if finding["ruleId"].rsplit(".", 1)[-1] != RULES[tool] or finding.get("kind", "fail") != "fail" or not finding["locations"]:
                    raise ValueError("Unexpected baseline finding")
                for loc in finding["locations"]:
                    physical = loc["physicalLocation"]
                    file = physical["artifactLocation"]["uri"].removeprefix("file:///src/").removeprefix("/src/").removeprefix("./")
                    line = physical["region"]["startLine"]
                    if type(line) is not int or line < 1:
                        raise ValueError("Invalid baseline line")
                    rows.append({"file": file, "line": line})
        if count != receipt["results_read"]:
            raise ValueError("Baseline result count mismatch")
        result[tool] = rows
    return result


def evaluate(folder, oracle_path):
    manifest = json.loads((folder / "manifest.json").read_text())
    if len(manifest) != 51:
        raise ValueError("Expected frozen 51-source cohort")
    # Discover before reading the labels. The detector receives only source and manifest.
    found = discover(folder / "source", manifest)
    raw = oracle_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != ORACLE_SHA256:
        raise ValueError("Frozen annotation digest mismatch")
    oracle = json.loads(raw)
    index, labels = index_oracle(manifest, oracle)
    for record in oracle["files"]:
        lines = (folder / "source" / record["file"]).read_bytes().splitlines()
        if any(n > len(lines) for site in record["locations"] for n in site["lines"]):
            raise ValueError("Annotation outside source")
    scanners = baseline(folder)
    union = scanners["semgrep"] + scanners["pmd"]
    weak = [r for r in found if r["status"] == "weak_literal"]
    arms = {**scanners, "scanner_union": union, "ast_literal_discovery": weak, "hybrid": union + weak}
    return {"label_scope": oracle["label_scope"], "oracle_sha256": ORACLE_SHA256,
            "discovery_status_counts": dict(Counter(r["status"] for r in found)),
            "same_corpus_development_followup": True, "model_requests": 0, "fresh_scanner_runs": 0,
            "scores": {name: score(index, labels, rows) for name, rows in arms.items()}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("oracle", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = evaluate(args.folder, args.oracle)
    if args.output:
        with args.output.open("x") as stream:
            json.dump(result, stream, indent=2)
    print(json.dumps(result, indent=2))
