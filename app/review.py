"""Turn base/head SARIF pairs into a portable pull request report."""
import argparse
import collections
import hashlib
import json
from pathlib import Path


MAX_SARIF_BYTES = 32 * 1024 * 1024


def read_scan(path):
    """Local adapter for a scanner artifact. Preserve usable sibling observations."""
    rows, issues = [], set()
    receipt = {"sha256": None, "issues": [], "results_read": 0}
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_SARIF_BYTES + 1)
        if len(raw) > MAX_SARIF_BYTES:
            raise ValueError("size_limit")
        receipt["sha256"] = hashlib.sha256(raw).hexdigest()
        exit_file = path.with_suffix(".exitcode")
        if exit_file.exists() and exit_file.read_text().strip() != "0":
            issues.add("scanner_exit")
        doc = json.loads(raw)
        if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list) or not doc["runs"]:
            raise ValueError("missing_runs")
        for run_index, run in enumerate(doc["runs"]):
            if not isinstance(run, dict):
                issues.add("malformed_run")
                continue
            if run.get("externalPropertyFileReferences"):
                issues.add("external_properties_unresolved")
            try:
                descriptors = run.get("tool", {}).get("driver", {}).get("rules", [])
                default_levels = {d["id"]: d.get("defaultConfiguration", {}).get("level", "warning") for d in descriptors}
            except (KeyError, AttributeError, TypeError):
                issues.add("malformed_rule_metadata")
                descriptors, default_levels = [], {}
            invocations = run.get("invocations", [])
            if not isinstance(invocations, list):
                issues.add("malformed_invocation")
                invocations = []
            for inv in invocations:
                if not isinstance(inv, dict) or inv.get("executionSuccessful") is not True:
                    issues.add("execution_unconfirmed")
                if isinstance(inv, dict):
                    if inv.get("ruleConfigurationOverrides"):
                        issues.add("rule_override_unresolved")
                    for field in ("toolExecutionNotifications", "toolConfigurationNotifications"):
                        notes = inv.get(field, [])
                        if not isinstance(notes, list) or any(not isinstance(n, dict) or n.get("level", "warning") in ("warning", "error") for n in notes):
                            issues.add("scanner_diagnostic")
            results = run.get("results")
            if not isinstance(results, list):
                issues.add("missing_results")
                continue
            for index, result in enumerate(results):
                try:
                    locations = result.get("locations", [])
                    if not isinstance(locations, list):
                        raise TypeError
                    for loc_index, location in enumerate(locations or [{}]):
                        physical = location.get("physicalLocation", {})
                        uri = physical.get("artifactLocation", {}).get("uri", "(unspecified)")
                        line = physical.get("region", {}).get("startLine", 0)
                        rule = result.get("ruleId")
                        rule_index = result.get("ruleIndex", -1)
                        if type(rule_index) is not int or rule_index < -1:
                            raise TypeError
                        if rule_index >= 0:
                            indexed = descriptors[rule_index]["id"]
                            if rule is not None and rule != indexed:
                                raise TypeError
                            rule = indexed
                        msg = result["message"]["text"]
                        level = result.get("level", default_levels.get(rule, "warning"))
                        if level not in ("note", "warning", "error", "none"):
                            raise TypeError
                        if type(line) is not int or line < 0 or not all(isinstance(v, str) for v in (rule, msg, uri, level)):
                            raise TypeError
                        rows.append(dict(rule=rule, file=uri.removeprefix("file:///src/").removeprefix("/src/").removeprefix("./"),
                                         line=line, severity=level, message=msg, fingerprint=result.get("partialFingerprints", {}),
                                         source_ref=f"{receipt['sha256']}#/runs/{run_index}/results/{index}",
                                         location_index=loc_index if locations else None))
                except (KeyError, TypeError, AttributeError, IndexError):
                    issues.add("malformed_result")
                else:
                    receipt["results_read"] += 1
    except FileNotFoundError:
        issues.add("missing_artifact")
    except (json.JSONDecodeError, UnicodeError, RecursionError):
        issues.add("invalid_json")
    except OSError:
        issues.add("unreadable_artifact")
    except ValueError as err:
        issues.add(str(err) if str(err) in {"size_limit", "missing_runs"} else "invalid_artifact")
    receipt["issues"] = sorted(issues)
    return rows, receipt


def load_sarif(path):
    rows, receipt = read_scan(path)
    if receipt["issues"]:
        raise ValueError(", ".join(receipt["issues"]))
    return rows


def identity(row):
    return (row["rule"], row["file"], json.dumps(row["fingerprint"], sort_keys=True) if row["fingerprint"] else row["line"], row["message"])


def compare(folder, tools, coverage=None):
    findings, status = [], {}
    for tool in tools:
        head, after = read_scan(folder / f"head-{tool}.sarif")
        base, before = read_scan(folder / f"base-{tool}.sarif")
        if coverage is not None:
            coverage[tool] = {"base": before, "head": after}
        status[tool] = "incomplete" if before["issues"] or after["issues"] else "complete"
        if before["issues"]:
            findings.extend(dict(**row, tool=tool, state="Baseline unavailable") for row in head)
            continue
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
    coverage = {}
    status, rows = compare(Path(a.input), a.tools, coverage)
    write_report(dict(repo=a.repo, commit=a.commit, title=a.title, tools=status, findings=rows, coverage=coverage), Path(a.output))
