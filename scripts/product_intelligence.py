"""Offline intelligence acceptance, source manifest and indexed-query measurement."""

import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import gzip
import json
import os
from pathlib import Path
import platform
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from app.cpe_snapshot import ingest, sha_file
from test_cpe_snapshot import feeds, ID


class EvidenceResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.successful_ids = []
        self.executed_ids = []

    def startTest(self, test):
        super().startTest(test)
        self.executed_ids.append(test.id())

    def addSuccess(self, test):
        super().addSuccess(test)
        self.successful_ids.append(test.id())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--live-cpe", action="store_true")
    parser.add_argument("--catalog")
    args = parser.parse_args()
    output = Path(args.output)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    suites = unittest.TestSuite()
    for pattern in (
        "test_cpe_snapshot.py",
        "test_intelligence_r2.py",
        "test_intelligence_r3.py",
        "test_intelligence_r3_native.py",
        "test_intelligence_r3_sources.py",
        "test_intelligence_quality.py",
        "test_certfr_refresh.py",
        "test_cpe_lookup.py",
        "test_cpe_documents.py",
        "test_dependency_assessment.py",
        "test_intelligence_cli.py",
        "test_cpe_acquisition.py",
        "test_bulk_intelligence.py",
        "test_vulnerability_catalog.py",
        "test_dependency_inventory.py",
        "test_dependency_correlation.py",
    ):
        suites.addTests(
            unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern=pattern)
        )
    with (output / "tests.log").open("w", encoding="utf-8") as log:
        result = unittest.TextTestRunner(
            stream=log, verbosity=2, resultclass=EvidenceResult
        ).run(suites)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        source = feeds(folder)
        dictionary_path, _ = source["dictionary"]
        dictionary = json.loads(gzip.decompress(dictionary_path.read_bytes()))
        prototype = dictionary["products"][0]["cpe"]
        dictionary["products"] = [
            dict(
                cpe=dict(
                    prototype,
                    cpeNameId=f"00000000-0000-4000-8000-{i:012x}",
                    cpeName=(
                        prototype["cpeName"]
                        if i == 1
                        else prototype["cpeName"].replace(":service:", f":service_{i}:")
                    ),
                )
            )
            for i in range(1, 1001)
        ]
        dictionary["totalResults"] = 1000
        raw = json.dumps(dictionary).encode()
        dictionary_path.write_bytes(gzip.compress(raw, mtime=0))
        source["dictionary"] = (
            dictionary_path,
            f"lastModifiedDate:2026-01-01T00:00:00Z\nsize:{len(raw)}\ngzSize:{dictionary_path.stat().st_size}\nsha256:{hashlib.sha256(raw).hexdigest()}".encode(),
        )
        manifest = ingest(folder / "snapshot.sqlite", source, "a" * 64)
        samples = []
        query_measurements = {}
        with closing(sqlite3.connect(folder / "snapshot.sqlite")) as db:
            sql = "SELECT body FROM records WHERE kind=? AND id=?"
            plan = db.execute(
                "EXPLAIN QUERY PLAN " + sql, ("dictionary", ID)
            ).fetchall()
            for index in range(1000):
                start = time.perf_counter_ns()
                assert db.execute(
                    sql, ("dictionary", f"00000000-0000-4000-8000-{index+1:012x}")
                ).fetchone()
                samples.append((time.perf_counter_ns() - start) / 1000000)
            queries = {
                "exact_name": (
                    "SELECT id FROM records WHERE kind=? AND name=?",
                    ("dictionary", prototype["cpeName"]),
                ),
                "vendor_product": (
                    "SELECT id FROM records WHERE kind=? AND vendor=? AND product=?",
                    ("dictionary", "example", "service"),
                ),
                "criteria_links": ("SELECT target FROM links WHERE target=?", (ID,)),
            }
            for name, (statement, parameters) in queries.items():
                durations = []
                for _ in range(100):
                    start = time.perf_counter_ns()
                    db.execute(statement, parameters).fetchall()
                    durations.append((time.perf_counter_ns() - start) / 1000000)
                query_measurements[name] = dict(
                    plan=db.execute(
                        "EXPLAIN QUERY PLAN " + statement, parameters
                    ).fetchall(),
                    samples=100,
                    p50_ms=statistics.median(durations),
                    p95_ms=sorted(durations)[94],
                    max_ms=max(durations),
                )
        summary = dict(
            schema="appsec.intelligence-acceptance.v1",
            mode="authored_offline_fixture",
            commit=subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
            ).strip(),
            python=platform.python_version(),
            sqlite=sqlite3.sqlite_version,
            machine=platform.machine(),
            timestamp=datetime.now(timezone.utc).isoformat(),
            tests=result.testsRun,
            failures=len(result.failures),
            errors=len(result.errors),
            skipped=len(result.skipped),
            vector_evidence={
                vector: next(
                    (
                        test
                        for test in result.successful_ids
                        if test.startswith("test_intelligence_r2.")
                        and ".test_" + vector + "_" in test
                    ),
                    None,
                )
                for vector in [
                    *(f"A{i:02}" for i in range(1, 10)),
                    *(f"N{i:02}" for i in range(1, 8)),
                    *(f"S{i:02}" for i in range(1, 6)),
                    *(f"I{i:02}" for i in range(1, 4)),
                    *(f"F{i:02}" for i in range(1, 5)),
                ]
            },
            suite_counts={
                module: dict(
                    tests=sum(t.startswith(module + ".") for t in result.executed_ids),
                    passed=sum(
                        t.startswith(module + ".") for t in result.successful_ids
                    ),
                    failures=sum(
                        t.id().startswith(module + ".") for t, _ in result.failures
                    ),
                    errors=sum(
                        t.id().startswith(module + ".") for t, _ in result.errors
                    ),
                    skipped=sum(
                        t.id().startswith(module + ".") for t, _ in result.skipped
                    ),
                )
                for module in sorted({t.split(".")[0] for t in result.executed_ids})
            },
            r3_vector_evidence={
                vector: next(
                    (
                        test
                        for test in result.successful_ids
                        if test.startswith("test_intelligence_r3")
                        and ".test_" + vector + "_" in test
                    ),
                    None,
                )
                for vector in [
                    *(f"I{i:02}" for i in range(1, 6)),
                    *(f"W{i:02}" for i in range(1, 6)),
                    *(f"S{i:02}" for i in range(1, 7)),
                    *(f"P{i:02}" for i in range(1, 5)),
                    *(f"F{i:02}" for i in range(1, 5)),
                ]
            },
            manifest=manifest,
            benchmark=dict(
                secondary_queries=query_measurements,
                method="warm SQLite exact indexed ID, 1000 dictionary rows, 1000 reads",
                query_plan=plan,
                p50_ms=statistics.median(samples),
                p95_ms=sorted(samples)[949],
                max_ms=max(samples),
                database_bytes=(folder / "snapshot.sqlite").stat().st_size,
            ),
            limitations=[
                "tiny_fixture_benchmark",
                "no_live_feed_or_large_catalog_acceptance",
            ],
        )
    live_ok = True
    if args.live_cpe and result.wasSuccessful():
        try:
            if not args.catalog:
                raise ValueError("--catalog is required for live acquisition")
            from app.vulnerability_catalog import Catalog
            from app.cpe_acquisition import acquire

            catalog_snapshot = Catalog(Path(args.catalog)).sources()["snapshot"]
            acquired = acquire(output / "raw")
            summary["live"] = ingest(output / "cpe.sqlite", acquired, catalog_snapshot)
        except (OSError, ValueError, KeyError) as error:
            live_ok = False
            summary["live"] = dict(
                status="incomplete", reason=type(error).__name__, message=str(error)
            )
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(output / "summary.json")
    return 0 if result.wasSuccessful() and live_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
