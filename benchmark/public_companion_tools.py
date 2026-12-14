"""Run one pinned defensive tool on selected files from the public release revision."""

import argparse
import json
import os
from pathlib import Path

from app import ecosystem
from app.course_admission import public_report
from app.ecosystem_prepare import database, inspect_digest
from app.operational_scan import TRIVY, capture, hashfile, image_id, materialize, tree
from app.review import read_scan


def execute(tool, commit, root, pinned):
    source, entries = tree(Path.cwd(), commit)
    if tool == "syft":
        paths = ["frontend/package.json", "frontend/pnpm-lock.yaml"]
    elif tool == "osv":
        paths = ["requirements-intelligence.txt"]
    elif tool == "zizmor":
        paths = sorted(path for path in entries if ecosystem.relevant(tool, path))
    elif tool in {"checkov", "trivy"}:
        paths = ["deploy/Dockerfile"]
    else:
        paths = []
    selected = materialize(source, {path: entries[path] for path in paths}, root / "source")
    src = root / "source"
    image = image_id(pinned) if tool == "trivy" else ecosystem.version(tool, pinned, root, lambda: None)
    evidence = {"tool": tool, "commit": commit, "image": pinned, "source_sha256": selected,
                "network_inside_scanner": False, "production_approved": False}
    if tool in {"checkov", "zizmor"}:
        rows, receipt, code = ecosystem.run_sarif(tool, image, src, selected, root / "scan.sarif", lambda: None)
        evidence.update(coverage=receipt, observations=len(rows), exit_code=code)
    elif tool == "trivy":
        result = root / "scan.sarif"
        code = capture(result, image, ["config", "--disable-telemetry", "--skip-check-update",
                       "--format", "sarif", "/src"], [(src, "/src", "ro")])
        rows, receipt = read_scan(result)
        evidence.update(coverage=receipt, observations=len(rows), exit_code=code)
    elif tool == "conftest":
        evidence.update(ecosystem.policy_check(image, ecosystem.policy_summary(public_report()), root, lambda: None))
    elif tool == "syft":
        bom = root / "bom.json"
        code = capture(bom, image, ["scan", "dir:/src", "-o", "cyclonedx-json"], [(src, "/src", "ro")])
        if code != 0:
            raise ValueError("Syft failed")
        digest = hashfile(bom)
        spec, components = ecosystem.parse_sbom(ecosystem.read_json(bom), digest)
        evidence.update(spec=spec, components=len(components), artifact_sha256=digest, exit_code=code)
    elif tool == "osv":
        # The dependency file is exactly the pinned project file. Its alias
        # selects the PyPI requirements parser without changing the bytes.
        (src / paths[0]).rename(src / "requirements.txt")
        cache = root / "advisories"
        db = cache / "osv-scalibr/PyPI/all.zip"
        data = database(db)
        for directory in (db.parent, db.parent.parent, cache):
            directory.chmod(0o755)
        db.chmod(0o444)
        result = root / "osv.json"
        code = capture(result, image, ["scan", "source", "--offline", "--format", "json", "--all-packages",
                       "--lockfile=/src/requirements.txt"], [(src, "/src", "ro"), (cache, "/osv", "ro")],
                       container_env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/osv"})
        if code not in {0, 1}:
            raise ValueError("OSV-Scanner failed")
        digest = hashfile(result)
        packages, observations = ecosystem.osv_projection(
            ecosystem.read_json(result), {"requirements.txt": selected[paths[0]]}, digest
        )
        evidence.update(packages=packages, observations=len(observations), database_sha256=data["sha256"],
                        artifact_sha256=digest, exit_code=code)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=("syft", "osv", "checkov", "zizmor", "conftest", "trivy"))
    parser.add_argument("commit")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    pinned = TRIVY if args.tool == "trivy" else inspect_digest(*ecosystem.RELEASES[args.tool][:2])
    receipt = execute(args.tool, args.commit, args.output, pinned)
    (args.output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
