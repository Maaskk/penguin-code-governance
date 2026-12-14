"""Admit an operator-verified GitHub Actions artifact for the pinned public cohort."""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import tempfile

from app.codeql_review_import import combined_report, import_pilot, summarize
from app.course_admission import ARTIFACTS, PIN, PUBLIC_INPUTS, public_report
from app.review import MAX_SARIF_BYTES, read_scan
from app.source_evidence import GitEvidence
from app.workspace_recovery import private_file


def admit(folder, checkout, execution):
    from deploy import store

    receipt = json.loads(private_file(folder / "receipt.json", 128 * 1024).read_bytes())
    manifest = json.loads(private_file(folder / "manifest.json", 128 * 1024).read_bytes())
    version = json.loads(private_file(folder / "version.log", 16 * 1024).read_bytes())
    if version["version"] != execution["version"]:
        raise ValueError("CodeQL version differs")
    origin = PurePosixPath(receipt["output"])
    if not origin.is_absolute() or ".." in origin.parts or not origin.name.startswith("codeql-public-"):
        raise ValueError("Invalid scanner evidence location")
    source = GitEvidence(checkout, PIN)
    original = public_report()
    with tempfile.TemporaryDirectory(prefix="verified-codeql-") as tmp:
        verified = Path(tmp)
        for path in sorted({row["file"] for row in original["findings"]}):
            citation = source.lookup(path, 1, 1)
            target = verified / "source" / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source._git("cat-file", "blob", citation["blob"]))
        sarif = private_file(folder / "codeql.sarif", MAX_SARIF_BYTES)
        (verified / "codeql.sarif").write_bytes(sarif.read_bytes())
        rows, coverage, notices = import_pilot(
            verified, receipt, manifest, source, original, scanner_snapshot=origin / "source"
        )
    report = combined_report(original, rows, coverage, notices)
    root = Path(__file__).resolve().parents[1]
    for tool, path in zip(ARTIFACTS, PUBLIC_INPUTS[1:]):
        _, raw_receipt = read_scan(root / path)
        report["coverage"][tool] = {"head": raw_receipt}
    report["title"] = "Public OWASP CodeQL execution on GitHub Actions"
    report["codeql_execution"] = execution
    report_id = store.publish(report, public_snapshot=True)
    return {"report": report_id, **summarize(report), "execution": execution}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--run", required=True)
    parser.add_argument("--workflow-commit", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    result = admit(args.artifact, args.checkout, {
        "run": args.run, "workflow_commit": args.workflow_commit, "version": "2.27.6"
    })
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
