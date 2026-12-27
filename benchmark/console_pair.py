"""Run both classroom style policies on one Java file and its negative control."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from app.agents import audit, markdown
from app.review import read_scan
from benchmark.classroom_console import SOURCE, CONTROL, RULE


def run_case(destination, source, codeql_first=False, progress=None):
    destination.mkdir()
    revision = hashlib.sha256(source.encode()).hexdigest()
    (destination / "Example.java").write_text(source)
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        src = work / "src"
        src.mkdir()
        (src / "Example.java").write_text(source)
        (work / "lesson.yml").write_text(RULE)
        def semgrep():
            with (destination / "semgrep.sarif").open("wb") as stream:
                subprocess.run(["semgrep", "scan", "--metrics=off", "--disable-version-check",
                                "--quiet", "--sarif", "--config", "../lesson.yml", "Example.java"],
                               cwd=src, stdout=stream, check=True, timeout=300)

        def codeql():
            subprocess.run(["codeql", "database", "create", "db", "--language=java",
                            "--build-mode=none", "--source-root=src", "--threads=2"], cwd=work, check=True, timeout=300)
            query = Path(__file__).resolve().with_name("console_codeql") / "Console.ql"
            subprocess.run(["codeql", "database", "analyze", "db", str(query),
                            "--format=sarifv2.1.0", "--threads=2", "--output",
                            str(destination.resolve() / "codeql.sarif")], cwd=work, check=True, timeout=300)

        for tool in ((codeql, semgrep) if codeql_first else (semgrep, codeql)):
            if progress:
                progress(tool.__name__)
            tool()
        if (src / "Example.java").read_text() != source:
            raise ValueError("Classroom input changed")

    findings = []
    coverage = {}
    for tool in ("semgrep", "codeql"):
        rows, coverage[tool] = read_scan(destination / (tool + ".sarif"))
        if coverage[tool]["issues"]:
            raise ValueError(coverage[tool])
        findings.extend(dict(row, tool=tool, state="Snapshot") for row in rows)
    report = audit(dict(title="Java classroom console style review", repo="classroom/console",
                        commit=revision, findings=findings, coverage=coverage,
                        tools={tool: "complete" for tool in coverage}))
    (destination / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    (destination / "report.md").write_text(markdown(report))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    root = parser.parse_args().destination
    root.mkdir(parents=True, exist_ok=True)
    example = run_case(root / "print", SOURCE)
    control = run_case(root / "control", CONTROL)
    expected = {("semgrep", "note"), ("codeql", "warning")}
    actual = {(row["tool"], row["severity"]) for row in example["findings"]}
    if actual != expected or len(example["reviews"]) != 1 or control["findings"]:
        raise ValueError("Unexpected classroom results. Inspect both scanner reports.")
    case = example["reviews"][0]
    if case["priority"] != "warning" or not case["needs_review"] or case["asvs_topic"]:
        raise ValueError("Expected one pending style review without an ASVS mapping")
