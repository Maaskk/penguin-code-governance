"""Run the pinned integration's offline suite inventory without live scanner gates."""

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "deploy"), str(ROOT / "app")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--child-suite")
    args = parser.parse_args()
    if args.child_suite:
        suite = unittest.defaultTestLoader.discover(
            str(ROOT / "tests"), pattern=args.child_suite + ".py"
        )
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        print(
            "INTELLIGENCE_SUITE_RESULT "
            + json.dumps(
                dict(
                    tests=result.testsRun,
                    failures=len(result.failures),
                    errors=len(result.errors),
                    skipped=len(result.skipped),
                    passed=result.wasSuccessful(),
                )
            )
        )
        return 0 if result.wasSuccessful() else 1
    from benchmark.product_pr import SUITES

    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    outcomes = []
    started = time.monotonic()
    for name in SUITES:
        command = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--output",
            str(output),
            "--child-suite",
            name,
        ]
        completed = subprocess.run(
            command,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        (output / (name + ".log")).write_text(completed.stdout)
        markers = [
            line
            for line in completed.stdout.splitlines()
            if line.startswith("INTELLIGENCE_SUITE_RESULT ")
        ]
        counts = (
            json.loads(markers[-1].split(" ", 1)[1])
            if markers
            else dict(tests=0, failures=0, errors=1, skipped=0, passed=False)
        )
        outcomes.append(dict(name=name, exit_code=completed.returncode, **counts))
        print(name, completed.returncode, flush=True)
    summary = dict(
        schema="appsec.intelligence-integration-check.v1",
        commit=subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        merged_integration="dbfc12abf303714be09aee26791c12b0f40b4a5a",
        suite_count=len(outcomes),
        tests=sum(r["tests"] for r in outcomes),
        failures=sum(r["failures"] for r in outcomes),
        errors=sum(r["errors"] for r in outcomes),
        skipped=sum(r["skipped"] for r in outcomes),
        suites=outcomes,
        elapsed_seconds=time.monotonic() - started,
        platform=platform.platform(),
        live_scanner_gate=False,
        model_requests=0,
    )
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return 0 if all(row["exit_code"] == 0 for row in outcomes) else 1


if __name__ == "__main__":
    raise SystemExit(main())
