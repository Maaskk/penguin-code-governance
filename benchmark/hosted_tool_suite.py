"""Run fixed-input defensive checks inside the isolated GitHub-hosted workflow."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from app import release_companions
from app.codeql_review_import import diagnostics
from app.hosted_tool_contract import REPOSITORY, SCHEMA, TOOLS, valid_receipt
from app.review import read_scan
from app.secret_pair import IMAGE as GITLEAKS
from benchmark import public_companion_tools, public_passive_tools

IMAGES = {
    "checkov": "bridgecrew/checkov@sha256:3f1d4443b31f76a125764803a786f1370a0fe84627d531e8890b7b5d35f73511",
    "opa": "openpolicyagent/conftest@sha256:0e77cdf7c1fcde035f3c579e4aaa6664ee2a8be5777eaa9af9f520cdd02280c0",
    "osv": "ghcr.io/google/osv-scanner@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde",
    "syft": "anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a",
    "trivy": "aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36",
    "zizmor": "ghcr.io/zizmorcore/zizmor@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516",
    "gitleaks": GITLEAKS,
    "zap": public_passive_tools.ZAP,
    "code-action": public_passive_tools.PYTHON,
}
DOWNLOADS = {
    "codeql": (
        "https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.6/codeql-bundle-linux64.tar.zst",
        "ebdb5704296af9751b378a03b24fe1f7ede5727455905bb64a9a82939beb1b4b",
    ),
    "scorecard": (
        "https://github.com/ossf/scorecard/releases/download/v5.7.0/scorecard_5.7.0_linux_amd64.tar.gz",
        "3b08ec0a8681806c3e744ec9210742a502c7d66f06f25523b70f7128738235d3",
    ),
}


def command(args, **kwargs):
    return subprocess.run(args, check=True, timeout=kwargs.pop("timeout", 180), **kwargs)


def download(tool, path):
    url, expected = DOWNLOADS[tool]
    command(["curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
             "--retry", "2", "--max-time", "620", "--max-filesize", str(3 * 1024**3),
             "--output", str(path), url], timeout=650)
    if release_companions.sha(path) != expected:
        raise ValueError("Tool download checksum differs")


def codeql(revision, work):
    archive = work / "codeql.zst"
    download("codeql", archive)
    command(["tar", "--zstd", "-xf", str(archive), "-C", str(work)], timeout=240)
    source = work / "source"
    source.mkdir()
    snapshot = work / "source.tar"
    command(["git", "archive", "--output", str(snapshot), revision, "app/java"])
    command(["tar", "-xf", str(snapshot), "-C", str(source)])
    isolate = ["sudo", "--preserve-env=HOME", "unshare", "--net", "--", "setpriv",
               "--reuid", str(os.getuid()), "--regid", str(os.getgid()), "--clear-groups",
               "--no-new-privs", str(work / "codeql/codeql")]
    database = work / "database"
    output = work / "codeql.sarif"
    command([*isolate, "database", "create", str(database), "--language=java",
             "--build-mode=none", "--source-root", str(source), "--threads=2", "--ram=4096"],
            timeout=480)
    command([*isolate, "database", "analyze", str(database), "codeql/java-queries",
             "--format=sarifv2.1.0", "--output", str(output), "--threads=2", "--ram=4096"],
            timeout=480)
    rows, coverage = read_scan(output)
    notices = diagnostics(json.loads(output.read_bytes()))
    count = len(notices)
    return {"observations": len(rows), "diagnostics": count}, bool(count or coverage["issues"]), coverage["sha256"]


def scorecard(work):
    archive = work / "scorecard.tgz"
    download("scorecard", archive)
    command(["tar", "-xf", str(archive), "-C", str(work), "scorecard"])
    output = work / "scorecard.json"
    with output.open("xb") as stream:
        command([str(work / "scorecard"), "--repo", "github.com/" + REPOSITORY,
                 "--checks", "Binary-Artifacts,CI-Tests,Code-Review,License,Maintained,Pinned-Dependencies,Security-Policy,Token-Permissions",
                 "--format", "json"], stdout=stream, timeout=150)
    raw = json.loads(output.read_bytes())
    return {"score_out_of_10": raw["score"], "checks": len(raw["checks"])}, len(raw["checks"]) != 8, release_companions.sha(output)


def gitleaks(revision, work):
    repo = work / "public.git"
    output = work / "gitleaks-output"
    command(["git", "init", "--bare", str(repo)])
    command(["git", "-C", str(repo), "fetch", "--depth=1", "--no-tags", str(Path.cwd()), revision])
    command(["sudo", "chown", "-R", "root:root", str(repo)])
    # The existing root-owned bare checkout requirement remains in place.
    helper = """
from pathlib import Path
import json, sys
from app.gitleaks_scan import run_scan
from app.secret_pair import IMAGE
repo, commit, output = sys.argv[1:]
paths = ["frontend/package.json", "deploy/Dockerfile", "requirements-intelligence.txt"]
result = run_scan(Path(repo), commit, paths, IMAGE, Path(output))
if result["status"] != "selected_scope_scanned":
    raise SystemExit("Restricted scan did not complete")
"""
    command(["sudo", sys.executable, "-c", helper, str(repo), revision, str(output)])
    command(["sudo", "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(output)])
    summary = json.loads((output / "summary.json").read_bytes())
    raw_report = output / "gitleaks.sarif"
    digest = release_companions.sha(raw_report)
    raw_report.unlink()
    return {"files": summary["selected_files"], "redacted_observations": summary["observations"]}, False, digest


def execute(tool, revision, work):
    if tool in IMAGES:
        command(["docker", "pull", IMAGES[tool]], timeout=360)
    if tool == "codeql":
        return codeql(revision, work)
    if tool == "scorecard":
        return scorecard(work)
    if tool == "gitleaks":
        return gitleaks(revision, work)
    if tool == "spotbugs":
        report = release_companions.spotbugs(work)
        return {"observations": len(report["observations"])}, False, report["artifact_sha256"]
    if tool == "cosign":
        report = release_companions.cosign(work, revision)
        return {"verified_signatures": len(report["signature_sha256"]),
                "tampering_rejected": report["tampering_rejected"]}, False, report["statement_sha256"]
    if tool in {"zap", "code-action"}:
        result = (public_passive_tools.passive_zap(work, work) if tool == "zap"
                  else public_passive_tools.code_action())
        digest = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
        if tool == "zap":
            return {"observations": result["observations"],
                    "scanner_requests_sent": result["scanner_requests_sent"]}, False, result["report_sha256"]
        return {"cases": result["rows"], "disagreements": result["totals"]["disagreements"]}, False, digest
    result = public_companion_tools.execute("conftest" if tool == "opa" else tool, revision, work, IMAGES[tool])
    if tool == "opa":
        return {"decision": result["decision"]}, False, result["artifact_sha256"]
    if tool == "syft":
        return {"components": result["components"]}, False, result["artifact_sha256"]
    if tool == "osv":
        return {"packages": result["packages"], "observations": result["observations"]}, False, result["artifact_sha256"]
    coverage = result["coverage"]
    if result["exit_code"] not in (0, 1) or not coverage["sha256"]:
        raise ValueError("Scanner did not produce usable evidence")
    return {"observations": result["observations"], "diagnostics": len(coverage["issues"])}, bool(coverage["issues"]), coverage["sha256"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=TOOLS)
    parser.add_argument("request")
    parser.add_argument("revision")
    parser.add_argument("run")
    parser.add_argument("work", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{32}", args.request) or not re.fullmatch(r"[a-f0-9]{40}", args.revision) or not args.run.isdigit():
        raise ValueError("Invalid workflow binding")
    os.umask(0o077)
    args.work.mkdir(mode=0o700)
    args.output.parent.mkdir(mode=0o700)
    metrics, incomplete, artifact = execute(args.tool, args.revision, args.work)
    receipt = {"schema": SCHEMA, "tool": args.tool, "request": args.request,
               "revision": args.revision, "run": int(args.run), "metrics": metrics,
               "status": "incomplete" if incomplete else "complete", "artifact_sha256": artifact}
    if not valid_receipt(receipt, tool=args.tool, request=args.request, revision=args.revision, run=int(args.run)):
        raise ValueError("Unexpected execution receipt")
    args.output.write_text(json.dumps(receipt, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
