"""Validate admission against the retained public two-scanner snapshot."""

import hashlib
from pathlib import Path

if __package__:
    from .agents import audit
    from .review import read_scan
else:
    from agents import audit
    from review import read_scan

PIN = "cf1a3e951c25e07dee587d5d6f5474f22f81928c"
SOURCE = "src/main/java/org/owasp/benchmark/testcode/"
ARTIFACTS = {
    "semgrep": ("fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4", "weak-java-digest"),
    "pmd": ("651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de", "WeakDigestLiteral"),
}
SCOPE_DIGEST = "127f43ecb646621fe41255ef4e253d6086a9375b59b1a02c0635fcf88a0a1a73"
PUBLIC_INPUTS = (
    "benchmark/planner/development-files.txt",
    "docs/research/r0/head-semgrep.sarif",
    "docs/research/r0/head-pmd.sarif",
)
ROOT = Path(__file__).resolve().parent


def public_report():
    files = [ROOT.parent / name if __package__ else ROOT / Path(name).name
             for name in PUBLIC_INPUTS]
    with files[0].open("rb") as stream:
        raw = stream.read(65537)
    if hashlib.sha256(raw).hexdigest() != SCOPE_DIGEST:
        raise ValueError("public_scope_integrity")
    paths = {name: SOURCE + name for name in raw.decode().splitlines()}
    findings = []
    for (tool, (sha, rule)), artifact in zip(ARTIFACTS.items(), files[1:]):
        rows, receipt = read_scan(artifact)
        if receipt["sha256"] != sha or receipt["issues"]:
            raise ValueError("public_artifact_integrity")
        for row in rows:
            if row["rule"].rsplit(".", 1)[-1] == rule:
                findings.append(dict(row, tool=tool, file=paths[row["file"]], state="Snapshot"))
    return audit({"repo": "OWASP-Benchmark/BenchmarkJava", "commit": PIN,
                  "tools": dict.fromkeys(ARTIFACTS, "complete"), "findings": findings})


def allowed_report(report, restricted):
    if restricted:
        raise ValueError("public_receipt_only")
    expected = public_report()
    if any(report.get(key) != expected[key] for key in ("repo", "commit", "tools", "findings", "reviews")):
        raise ValueError("public_receipt_only")
    return expected
