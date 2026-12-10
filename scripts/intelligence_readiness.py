"""One offline command for intelligence regressions, scale, and authored source receipts."""

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import importlib.metadata
import io
import json
import os
from pathlib import Path
import platform
import sqlite3
import stat
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def write(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(value, indent=2) + "\n")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(output):
    started = time.monotonic()
    pins = {
        "packaging": "25.0",
        "semantic-version": "2.10.0",
        "packageurl-python": "0.17.6",
    }
    installed = {name: importlib.metadata.version(name) for name in pins}
    if installed != pins:
        raise ValueError("Pinned intelligence libraries required")
    if os.name != "posix":
        raise ValueError("Use Linux/POSIX for the complete symlink/FIFO acceptance")
    import tempfile

    mode = stat.S_IMODE(Path(tempfile.gettempdir()).stat().st_mode)
    if mode & 0o077:
        raise ValueError("Private temporary directory required; set TMPDIR")
    os.umask(0o077)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)

    def command(script, folder):
        with (output / (folder + "-launch.log")).open("x", encoding="utf-8") as log:
            subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / script),
                    "--output",
                    str(output / folder),
                ],
                cwd=ROOT,
                stdout=log,
                stderr=subprocess.STDOUT,
                check=True,
            )

    command("product_intelligence.py", "acceptance")
    tests = json.loads((output / "acceptance/summary.json").read_text())
    assert tests["tests"] >= 99 and not (
        tests["failures"] or tests["errors"] or tests["skipped"]
    )
    assert len(tests["vector_evidence"]) == 28 and all(
        tests["vector_evidence"].values()
    )
    assert len(tests["r3_vector_evidence"]) == 24 and all(
        tests["r3_vector_evidence"].values()
    )
    command("intelligence_scale_check.py", "scale")
    command("intelligence_example.py", "inventory-example")
    from app.osv_retained import retain, assessment_row, validate
    from app.dependency_assessment import assess, verify, POLICY
    from app.cpe_snapshot import encoded

    raw = b'{"id":"x_AUTHORED-R3","affected":[{"package":{"ecosystem":"npm","name":"example"},"versions":["1.2.0"]}]}'
    retained = retain(
        raw,
        source="osv:authored",
        record_id="x_AUTHORED-R3",
        captured_at="2026-12-10T00:00:00Z",
    )
    assert validate(retained) == retained
    component = dict(
        purl="pkg:npm/example@1.2.0", version="1.2.0", source_ref="authored/component/0"
    )
    scope = dict(
        repository="authored/example",
        revision="a" * 40,
        inventory_sha256="b" * 64,
        component_ref=component["source_ref"],
    )
    row = assessment_row(retained)
    receipt = assess(component, [row], scope, "c" * 64, as_of="2026-12-10T00:00:00Z")
    assert verify(
        receipt, component, [row], scope, "c" * 64, as_of="2026-12-10T00:00:00Z"
    )
    write(output / "retained-osv.json", retained)
    write(output / "retained-assessment.json", receipt)
    # Independently distinct digest domains in a small, clearly authored tar.
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        member = tarfile.TarInfo("authored.json")
        member.size = len(raw)
        archive.addfile(member, io.BytesIO(raw))
    expanded = buffer.getvalue()
    compressed = gzip.compress(expanded, mtime=0)
    domains = {
        name: hashlib.sha256(value).hexdigest()
        for name, value in dict(
            compressed=compressed, expanded_tar=expanded, member=raw
        ).items()
    }
    assert len(set(domains.values())) == 3
    write(
        output / "checksum-domain.json",
        dict(
            mode="authored_fixture_not_official",
            hashes=domains,
            bytes=dict(
                compressed=len(compressed), expanded_tar=len(expanded), member=len(raw)
            ),
            official_status="blocked_unverified_tar_member_aggregation_and_chunk_headers",
            official_documentation=[
                "https://nvd.nist.gov/vuln/data-feeds",
                "https://www.nist.gov/itl/nvd",
            ],
            documentation_review_date="2026-12-10",
            archive_downloads=0,
        ),
    )
    files = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        text=True,
    ).splitlines()
    code_hashes = {
        name: digest(ROOT / name)
        for name in sorted(set(files))
        if (
            name.startswith(("app/", "scripts/", "tests/"))
            and name.endswith((".py", ".sh"))
        )
        or name == "requirements-intelligence.txt"
    }
    protected = [
        "app/product_pr.py",
        "app/vulnerability_catalog.py",
        "app/bulk_intelligence.py",
        "app/certfr.py",
        "deploy",
        "frontend",
        ".github",
        "benchmark/admitted_intelligence.py",
    ]
    diff = subprocess.check_output(
        ["git", "diff", "36f3f69", "--", *protected], cwd=ROOT, text=True
    )
    assert not diff, "Shared/platform source changed"
    scale = json.loads((output / "scale/summary.json").read_text())
    summary = dict(
        schema="appsec.intelligence-readiness.v1",
        mode="authored_offline",
        commit=subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        worktree_dirty=bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=ROOT, text=True
            ).strip()
        ),
        tested_file_sha256=code_hashes,
        python=platform.python_version(),
        sqlite=sqlite3.sqlite_version,
        platform=platform.platform(),
        libraries=installed,
        policy=POLICY,
        tests=tests["tests"],
        failures=tests["failures"],
        errors=tests["errors"],
        skipped=tests["skipped"],
        suite_counts=tests["suite_counts"],
        r2_vectors=tests["vector_evidence"],
        r3_vectors=tests["r3_vector_evidence"],
        test_log_sha256=digest(output / "acceptance/tests.log"),
        source_input_sha256=retained["raw_sha256"],
        retained_envelope_bytes=len(encoded(retained).encode()),
        retained_raw_bytes=len(raw),
        retained_verified=True,
        scales=[
            {k: v for k, v in item.items() if k != "source_manifest"}
            for item in scale["scales"]
        ],
        source_read_only_verified=True,
        production_approved=False,
        private_reports=0,
        model_requests=0,
        network_requests=0,
        archive_downloads=0,
        elapsed_seconds=time.monotonic() - started,
        timestamp=datetime.now(timezone.utc).isoformat(),
        blockers=[
            "official full archives not authorized",
            "official CPE hash domain/chunk headers not validated",
            "operational bridge migration requires platform review; no operational gate run",
        ],
    )
    write(output / "summary.json", summary)
    print(
        json.dumps(
            dict(
                tests=summary["tests"],
                r2_vectors=28,
                r3_vectors=24,
                output=str(output),
                status="offline_verified",
            )
        )
    )
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    sys.exit(run(parser.parse_args().output))
