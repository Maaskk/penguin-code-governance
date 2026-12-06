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
            head = load_sarif(folder / f"head-{tool}.sarif")
        except (ValueError, KeyError, TypeError, OSError):
            status[tool] = "incomplete"
            continue
        try:
            base = load_sarif(folder / f"base-{tool}.sarif")
        except (ValueError, KeyError, TypeError, OSError):
            status[tool] = "incomplete"
            findings.extend(dict(**row, tool=tool, state="Baseline unavailable") for row in head)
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


if __package__:
    from .agents import audit, markdown, sarif
else:
    from agents import audit, markdown, sarif


def write_report(report, output):
    output.mkdir(parents=True, exist_ok=True)
    audit(report)
    (output / "review.md").write_text(markdown(report))
    (output / "review.sarif").write_text(json.dumps(sarif(report)))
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
