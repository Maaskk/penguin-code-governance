"""Network-isolated Semgrep over an operator-approved revision pair."""
from pathlib import Path

from . import fresh_static
from .operational_scan import ROOT, hashfile

VERSION = "1.188.0"
RULES = ROOT / "rules.yml"
WHEEL_SHA256 = "3f735055464fd2d3737b479d4e965d47e93803c59c872678efce552e84c69d9f"


def runtime(path):
    return fresh_static.wheel_runtime(
        path, tool="semgrep", version=VERSION, wheel_sha256=WHEEL_SHA256,
        rules_sha256=hashfile(RULES), adapter=Path(__file__), minimum_files=2,
    )


def command(config, paths):
    return [config["binary"], "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore",
            "--strict", "--no-rewrite-rule-ids", "--jobs", "1", "--max-memory", "192",
            "--timeout", "10", "--max-target-bytes", "2097152",
            "--config", str(RULES), "--sarif", "."]


def scan(item, config, folder, check, restricted):
    return fresh_static.scan(item, config, folder, check, restricted, tool="semgrep",
                             driver="Semgrep OSS", version_key="semanticVersion",
                             rules_sha256=hashfile(RULES), command=command)
