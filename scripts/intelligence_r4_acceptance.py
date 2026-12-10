"""Offline R4 acceptance: unchanged 16-suite R3 gate, new vectors, bounded measurements."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import resource
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from app.cpe_snapshot import encoded
from app.dependency_assessment import assess
from app.intelligence_coverage import build_coverage, verify_coverage
from app.intelligence_tool_evidence import build_tool_evidence, verify_tool_evidence
from app.intelligence_evidence_common import publish_new
from scripts.intelligence_r4 import authored_inputs, example

BASE = "91c1ff8373193f40175ac4b9e9f6f0b89305d97c"
PINS = {
    "packaging": "25.0",
    "semantic-version": "2.10.0",
    "packageurl-python": "0.17.6",
}
PATTERNS = (
    "test_intelligence_r4_coverage.py",
    "test_intelligence_r4_feed.py",
    "test_intelligence_r4_tools.py",
    "test_intelligence_r4_publication.py",
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def file_sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Result(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.executed = []
        self.passed = []

    def startTest(self, test):
        super().startTest(test)
        self.executed.append(test.id())

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.append(test.id())


def measurement(size):
    started = time.perf_counter()
    r3_seconds = 0.0
    output_bytes = 0
    chain = hashlib.sha256()
    for index in range(size):
        if time.perf_counter() - started > 300:
            raise ValueError("bounded_measurement_deadline")
        inputs = authored_inputs(index, conflict=bool(index % 2))
        phase = time.perf_counter()
        receipt = assess(**inputs)
        r3_seconds += time.perf_counter() - phase
        coverage = build_coverage(inputs, receipt)
        assert verify_coverage(coverage, inputs, receipt)
        role = "A3" if index % 2 == 0 else "A4"
        tool = build_tool_evidence(inputs, receipt, coverage, role=role)
        assert verify_tool_evidence(tool, inputs, receipt, coverage, role=role)
        assert tool["evidence"]["human_review_required"]
        raw = encoded(tool).encode()
        output_bytes += len(raw)
        chain.update(len(raw).to_bytes(8, "big"))
        chain.update(raw)
    elapsed = time.perf_counter() - started
    return dict(
        entries=size,
        elapsed_seconds=elapsed,
        r3_creation_seconds=r3_seconds,
        companion_and_tool_recomputation_seconds=elapsed - r3_seconds,
        tool_output_bytes=output_bytes,
        tool_output_chain_sha256=chain.hexdigest(),
        peak_rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        * (1 if sys.platform == "darwin" else 1024),
        method="distinct authored component refs; alternating missing/conflicting sources; build and verify both companions",
        limitations=[
            "single_process_fixture_cost_not_production_throughput",
            "peak_rss_is_process_high_water_not_isolated_allocation",
        ],
    )


def run(output):
    if {name: version(name) for name in PINS} != PINS:
        raise ValueError("pinned_libraries_required")
    if (
        os.name != "posix"
        or stat.S_IMODE(Path(tempfile.gettempdir()).stat().st_mode) & 0o077
    ):
        raise ValueError("private_posix_tmpdir_required")
    os.umask(0o077)
    output = Path(output).absolute()
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    if stat.S_IMODE(output.stat().st_mode) & 0o077:
        raise ValueError("private_output_directory_required")
    baseline_paths = set(git("ls-tree", "-r", "--name-only", BASE).splitlines())
    changed = set(git("diff", "--name-only", BASE).splitlines())
    allowed_original = {"docs/HAMZA_PROGRESS.md", "docs/HAMZA_NEXT.md"}
    assert not (
        (changed & baseline_paths) - allowed_original
    ), "Existing R3/platform files changed"
    # Execute unchanged runner, preserving its exact original semantics and suite inventory.
    with (output / "r3-launch.log").open("x", encoding="utf-8") as log:
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/product_intelligence.py"),
                "--output",
                str(output / "r3"),
            ],
            cwd=ROOT,
            stdout=log,
            stderr=subprocess.STDOUT,
            check=True,
        )
    r3 = json.loads((output / "r3/summary.json").read_text())
    assert r3["tests"] == 136 and len(r3["suite_counts"]) == 16
    assert not (r3["failures"] or r3["errors"] or r3["skipped"])
    suite = unittest.TestSuite()
    for pattern in PATTERNS:
        suite.addTests(
            unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern=pattern)
        )
    with (output / "r4-tests.log").open("x", encoding="utf-8") as stream:
        result = unittest.TextTestRunner(
            stream=stream, verbosity=2, resultclass=Result
        ).run(suite)
    counts = {}
    for module in sorted({test.split(".")[0] for test in result.executed}):
        counts[module] = dict(
            tests=sum(t.startswith(module + ".") for t in result.executed),
            passed=sum(t.startswith(module + ".") for t in result.passed),
            failures=sum(t.id().startswith(module + ".") for t, _ in result.failures),
            errors=sum(t.id().startswith(module + ".") for t, _ in result.errors),
            skipped=sum(t.id().startswith(module + ".") for t, _ in result.skipped),
        )
    vectors = {test.split(".test_")[1].split("_", 1)[0]: test for test in result.passed}
    test_receipt = dict(
        tests=result.testsRun,
        failures=len(result.failures),
        errors=len(result.errors),
        skipped=len(result.skipped),
        suite_counts=counts,
        vector_evidence=vectors,
    )
    publish_new(output / "r4-tests.json", test_receipt)
    if not result.wasSuccessful() or result.skipped:
        return 1
    example(output / "example")
    timings = [measurement(size) for size in (1, 10, 100, 1000)]
    paths = sorted(
        set(git("ls-files", "--cached", "--others", "--exclude-standard").splitlines())
    )
    code_hashes = {
        name: file_sha(ROOT / name)
        for name in paths
        if (
            name.startswith(("app/", "scripts/", "tests/"))
            and name.endswith((".py", ".sh"))
        )
        or name == "requirements-intelligence.txt"
    }
    example_hashes = {
        str(p.relative_to(output / "example")): file_sha(p)
        for p in sorted((output / "example").rglob("*.json"))
    }
    summary = dict(
        schema="appsec.intelligence-r4-acceptance.v1",
        mode="authored_offline_only",
        commit=git("rev-parse", "HEAD"),
        base=BASE,
        worktree_dirty=bool(git("status", "--porcelain")),
        tested_file_sha256=code_hashes,
        python=platform.python_version(),
        sqlite=__import__("sqlite3").sqlite_version,
        platform=platform.platform(),
        libraries=PINS,
        timestamp=datetime.now(timezone.utc).isoformat(),
        r3_tests=r3["tests"],
        r3_suite_counts=r3["suite_counts"],
        r4_tests=result.testsRun,
        total_tests=r3["tests"] + result.testsRun,
        failures=0,
        errors=0,
        skipped=0,
        r4_suite_counts=counts,
        r4_vector_evidence=vectors,
        prior_r2_vectors=r3["vector_evidence"],
        prior_r3_vectors=r3["r3_vector_evidence"],
        r3_test_log_sha256=file_sha(output / "r3/tests.log"),
        r4_test_log_sha256=file_sha(output / "r4-tests.log"),
        measurements=timings,
        authored_example_sha256=example_hashes,
        original_r3_and_platform_sources_unchanged=True,
        network_requests=0,
        model_requests=0,
        official_archive_downloads=0,
        private_reports=0,
        operational_agent_calls=0,
        production_approved=False,
        macos_status="not_tested_in_this_run",
        windows_status="R4_not_tested_native",
        limitations=[
            "official_hash_domain_still_unresolved",
            "no_active_platform_or_agent_integration",
            "local_assertions_not_remote_source_authentication",
            "no_live_source_acceptance",
        ],
    )
    publish_new(output / "acceptance.json", summary)
    print(
        json.dumps(
            dict(
                status="offline_verified",
                r3_tests=r3["tests"],
                r4_tests=result.testsRun,
                total_tests=summary["total_tests"],
                r4_vectors=len(vectors),
            )
        )
    )
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    raise SystemExit(run(parser.parse_args().output))
