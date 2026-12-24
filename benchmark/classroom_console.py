"""Two isolated style checks on a fixed generated Java lesson only."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from app.operational_scan import PMD, SEMGREP
from app.review import read_scan

SOURCE = 'class Example { void greet() { System.out.println("Hello"); } }\n'
CONTROL = 'class Example { void greet() { } }\n'
RULE = """rules:
  - id: classroom-console
    languages: [java]
    severity: INFO
    message: Direct console output
    pattern: System.out.println(...)
"""


def scan(destination, clean=False):
    def check(tool):
        image, args, rule = commands[tool]
        output = destination / f"{tool}.sarif"
        with output.open("xb") as stream:
            subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none",
                            "--cap-drop=ALL", "--security-opt=no-new-privileges",
                            "--memory=1g", "--cpus=1", "-v", f"{folder}:/src:ro", "-w", "/src",
                            image, *args], stdout=stream, timeout=150, check=True)
        rows, receipt = read_scan(output)
        if (receipt["issues"] or len(rows) != (0 if clean else 1)
                or any((r["file"], r["line"], r["rule"]) != ("Example.java", 1, rule) for r in rows)):
            raise ValueError(f"Unexpected {tool} classroom result: {receipt['issues']}")
        return [dict(row, tool=tool, state="New") for row in rows]

    commands = {
        "semgrep": (SEMGREP, ["semgrep", "scan", "--metrics=off", "--disable-version-check",
                               "--quiet", "--sarif", "--config", "lesson.yml", "Example.java"], "classroom-console"),
        "pmd": (PMD, ["check", "-d", "Example.java", "-R", "category/java/bestpractices.xml/SystemPrintln",
                      "-f", "sarif", "--no-fail-on-violation", "--no-progress"], "SystemPrintln"),
    }
    with TemporaryDirectory() as directory:
        folder = Path(directory)
        folder.chmod(0o755)
        (folder / "Example.java").write_text(CONTROL if clean else SOURCE)
        (folder / "lesson.yml").write_text(RULE)
        for path in folder.iterdir():
            path.chmod(0o644)
        with ThreadPoolExecutor(max_workers=2) as pool:
            return [row for batch in pool.map(check, commands) for row in batch]


def comparison_files(output):
    """Align only the known container path. Keep both scanner originals intact."""
    import json
    import shutil
    target = output / "Compare"
    target.mkdir()
    shutil.copyfile(output / "semgrep.sarif", target / "semgrep.sarif")
    report = json.loads((output / "pmd.sarif").read_bytes())
    for run in report["runs"]:
        for result in run["results"]:
            for location in result["locations"]:
                artifact = location["physicalLocation"]["artifactLocation"]
                if artifact["uri"] in ("file:///src/Example.java", "/src/Example.java", "./Example.java"):
                    artifact["uri"] = "Example.java"
    (target / "pmd.sarif").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
