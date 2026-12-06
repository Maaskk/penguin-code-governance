"""Turn base/head SARIF pairs into a portable pull request report."""
import argparse
import collections
import json
from pathlib import Path


def load_sarif(path):
    data = json.loads(path.read_text())
    if not data.get("runs"):
        raise ValueError("No scanner runs")
    records = []
    for run in data["runs"]:
        if any(not inv.get("executionSuccessful", True) for inv in run.get("invocations", [])):
            raise ValueError("Scanner reported failure")
        if any(n.get("level") == "error" for inv in run.get("invocations", []) for n in inv.get("toolExecutionNotifications", [])):
            raise ValueError("Incomplete scanner coverage")
        for result in run["results"]:
            for location in result.get("locations", []) or [{}]:
                loc = location.get("physicalLocation", {})
                region = loc.get("region", {})
                records.append(dict(rule=result["ruleId"], file=loc.get("artifactLocation", {}).get("uri", "(unspecified)").removeprefix("file:///src/").removeprefix("/src/").removeprefix("./"),
                                    line=region.get("startLine", 0), severity=result.get("level", "warning"),
                                    message=result["message"]["text"], fingerprint=result.get("partialFingerprints", {})))
    return records


def identity(row):
    return (row["rule"], row["file"], json.dumps(row["fingerprint"], sort_keys=True) if row["fingerprint"] else row["line"], row["message"])


def compare(folder, tools):
    findings, status = [], {}
    for tool in tools:
        try:
            base, head = [load_sarif(folder / f"{side}-{tool}.sarif") for side in ("base", "head")]
        except (ValueError, KeyError, TypeError, OSError):
            status[tool] = "incomplete"
            continue
        status[tool] = "complete"
        prior = collections.Counter(map(identity, base))
        for row in head:
            key = identity(row)
            existing = prior[key] > 0
            if existing:
                prior[key] -= 1
            findings.append(dict(**row, tool=tool, state="Existing" if existing else "New"))
    return status, findings


def write_report(report, output):
    output.mkdir(parents=True, exist_ok=True)
    # Preserve raw evidence. Combine only matching rule families at the same location.
    families = {"B101": "assert-check", "review-python-assert": "assert-check",
                "B324": "hash-policy", "review-md5": "hash-policy"}
    groups = collections.defaultdict(list)
    for row in report["findings"]:
        family = families.get(row["rule"].split(".")[-1], row["tool"] + "/" + row["rule"])
        groups[(row["file"], row["line"], family)].append(row)
    report["reviews"] = []
    for (file, line, family), evidence in groups.items():
        levels = {r["severity"] for r in evidence}
        review = dict(file=file, line=line, family=family, evidence=evidence,
                      priority=next((k for k in ("error", "warning", "note") if k in levels), "unknown"),
                      needs_review=len(levels) > 1, asvs_topic="ASVS 5.0 V11 Cryptography" if family == "hash-policy" else None)
        report["reviews"].append(review)
    lines = ["# " + report["title"], "", "Revision: " + report["commit"], "",
             ", ".join(f"{k}: {v}" for k,v in report["tools"].items())]
    for review in report["reviews"]:
        lines.extend(["", f"## {review['file']}:{review['line']}", "Priority: " + review["priority"]])
        for row in review["evidence"]:
            lines.append(f"* {row['tool']} ({row['rule']}): {row['severity']}, {row['state']}")
        if review["needs_review"]:
            lines.append("Reviewer decision requested because scanner levels differ.")
        if review["asvs_topic"]:
            lines.append("Manual verification topic: " + review["asvs_topic"])
    (output / "review.md").write_text("\n".join(lines) + "\n")
    payload = json.dumps(report, ensure_ascii=True)
    (output / "report.json").write_text(payload)
    template = Path(__file__).with_name("review.html").read_text()
    (output / "index.html").write_text(template.replace("REPORT_PAYLOAD", payload.replace("<", r"\u003c")))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("input", "output", "repo", "commit", "title"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--tools", nargs="+", default=["semgrep"])
    a = p.parse_args()
    status, rows = compare(Path(a.input), a.tools)
    write_report(dict(repo=a.repo, commit=a.commit, title=a.title, tools=status, findings=rows), Path(a.output))
