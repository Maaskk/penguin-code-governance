"""Generate bounded authored CPE feeds and measure each scale in a separate process."""

import argparse
from contextlib import closing
import gzip
import hashlib
import json
from pathlib import Path
import platform
import random
import resource
import sqlite3
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.cpe_snapshot import ingest, encoded, sha_file
from app.cpe_profile import ResourceProfile
from app.snapshot_session import VerifiedDatabase


def fixture_feed(folder, kind, count):
    path = folder / (kind + ".gz")
    key = "products" if kind == "dictionary" else "matchStrings"
    digest = hashlib.sha256()
    expanded = 0
    with gzip.GzipFile(filename=str(path), mode="wb", mtime=0) as stream:

        def emit(raw):
            nonlocal expanded
            expanded += len(raw)
            digest.update(raw)
            stream.write(raw)

        emit(
            (
                '{"version":"2.0","totalResults":' + str(count) + ',"' + key + '":['
            ).encode()
        )
        for i in range(1, count + 1):
            name = f"cpe:2.3:a:example:service_{i}:1.0.0:*:*:*:*:*:*:*"
            ident = f"00000000-0000-4000-8000-{i:012x}"
            body = dict(
                created="2026-01-01T00:00:00Z", lastModified="2026-01-01T00:00:00Z"
            )
            if kind == "dictionary":
                body.update(
                    cpeNameId=ident,
                    cpeName=name,
                    deprecated=False,
                    titles=[dict(lang="en", title="Authored scale fixture")],
                )
                row = dict(cpe=body)
            else:
                body.update(
                    matchCriteriaId="10000000-0000-4000-8000-000000000001",
                    criteria=name,
                    status="Active",
                    matches=[dict(cpeNameId=ident, cpeName=name)],
                )
                row = dict(matchString=body)
            emit((b"," if i > 1 else b"") + encoded(row).encode())
        emit(b"]}")
    meta = f"lastModifiedDate:2026-01-01T00:00:00Z\nsize:{expanded}\ngzSize:{path.stat().st_size}\nsha256:{digest.hexdigest()}".encode()
    return path, meta


def run_scale(output, size):
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    sources = {
        kind: fixture_feed(output, kind, count)
        for kind, count in (("dictionary", size), ("match", 1))
    }
    profile = ResourceProfile(transaction_rows=1000, deadline_seconds=600).validate()
    path = output / "snapshot.sqlite"
    started = time.perf_counter()
    manifest = ingest(path, sources, "a" * 64, profile=profile)
    elapsed = time.perf_counter() - started
    query = "SELECT body FROM records WHERE kind=? AND id=?"
    rng = random.Random(17)
    durations = []
    verified_started = time.perf_counter()
    with VerifiedDatabase(path, expected_sha256=sha_file(path)) as session:
        plan = session.db.execute(
            "EXPLAIN QUERY PLAN " + query,
            ("dictionary", "00000000-0000-4000-8000-000000000001"),
        ).fetchall()
        for _ in range(500):
            index = rng.randint(1, size)
            started = time.perf_counter_ns()
            assert session.db.execute(
                query, ("dictionary", f"00000000-0000-4000-8000-{index:012x}")
            ).fetchone()
            durations.append((time.perf_counter_ns() - started) / 1000000)
        assert session.db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    verified_seconds = time.perf_counter() - verified_started
    recovery = output / "recovered.sqlite"
    try:
        ingest(
            recovery,
            sources,
            "a" * 64,
            profile=profile,
            batch_size=1000,
            interrupt_after=min(1000, size),
        )
        raise AssertionError("Interruption did not occur")
    except InterruptedError:
        pass
    before = sha_file(path)
    recovered = ingest(recovery, sources, "a" * 64, profile=profile, previous=path)
    assert recovered["snapshot"] == manifest["snapshot"] and sha_file(path) == before
    summary = dict(
        mode="authored_scale_fixture",
        rows=size,
        match_rows=1,
        source_manifest=manifest,
        import_seconds=elapsed,
        rows_per_second=(size + 1) / elapsed,
        database_bytes=path.stat().st_size,
        query_plan=plan,
        query_p50_ms=statistics.median(durations),
        query_p95_ms=sorted(durations)[474],
        query_max_ms=max(durations),
        query_method="500 warm indexed queries, seeded random ID",
        verified_batch_seconds=verified_seconds,
        whole_file_hash_pass_seconds=session.hash_pass_seconds,
        hash_method="two full descriptor hash passes; excluded from per-query latency",
        peak_rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
        recovery_verified=True,
        previous_unchanged=True,
        python=platform.python_version(),
        sqlite=sqlite3.sqlite_version,
    )
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--sizes", nargs="+", type=int, default=[1000, 10000, 100000])
    parser.add_argument("--child-size", type=int)
    args = parser.parse_args()
    if args.child_size:
        if args.child_size not in (1000, 10000, 100000):
            raise ValueError("Unsupported fixture size")
        run_scale(Path(args.output), args.child_size)
        return 0
    root = Path(args.output)
    root.mkdir(parents=True, exist_ok=False, mode=0o700)
    reports = []
    for size in args.sizes:
        folder = root / str(size)
        subprocess.run(
            [
                sys.executable,
                __file__,
                "--output",
                str(folder),
                "--child-size",
                str(size),
            ],
            check=True,
        )
        reports.append(json.loads((folder / "summary.json").read_text()))
        print("verified", size, flush=True)
    (root / "summary.json").write_text(
        json.dumps(
            dict(
                schema="appsec.intelligence-scale.v1",
                scales=reports,
                official_feed=False,
            ),
            indent=2,
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
