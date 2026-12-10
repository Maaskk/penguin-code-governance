"""Independent continuation of the accepted 161f11c checkpoint.

Retry only copy publication; retain safe code-location diagnostics. Exercise
the exact R3 tested Git archive separately with pinned dependencies. This
does not merge R3, approve a deployment, or repeat the platform release gate.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir, private_file
from benchmark.enrichment_acceptance import accepted_semantics
from benchmark.enriched_review import enrich
from benchmark.intelligence_preview import (child_dependencies, materialize,
                                            verify_archive)
from benchmark.product_cycle import persist, read_doc, release_gate, revision
from benchmark.release_rehearsal import ROOT, git

PLATFORM = "161f11cf6fe2d563e15173b609c372c4b59d0a03"
R3 = "6edf0c059babb3ae02a66d3c68847f92b7d746e4"
DELIVERY = "91c1ff8373193f40175ac4b9e9f6f0b89305d97c"
SUITES = ("test_cpe_snapshot", "test_intelligence_r2", "test_intelligence_r3",
          "test_intelligence_r3_native", "test_intelligence_r3_sources",
          "test_intelligence_quality", "test_certfr_refresh", "test_cpe_lookup",
          "test_cpe_documents", "test_dependency_assessment", "test_intelligence_cli",
          "test_cpe_acquisition", "test_bulk_intelligence", "test_vulnerability_catalog",
          "test_dependency_inventory", "test_dependency_correlation")
ALLOWED = {"benchmark/next_acceptance.py", "docs/architecture/next-acceptance.md"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def failure(exc):
    """Do not serialize exception text, raw traceback, locals or absolute paths."""
    frames = []
    tb = exc.__traceback__
    while tb is not None:
        code = tb.tb_frame.f_code
        try:
            path = Path(code.co_filename).resolve().relative_to(ROOT)
        except (ValueError, OSError, RuntimeError):
            path = None
        if (path is not None and len(path.parts) == 2
                and path.parts[0] in ("app", "benchmark", "deploy")
                and path.suffix == ".py"):
            frames.append({"module": path.as_posix(), "function": code.co_name,
                           "line": tb.tb_lineno})
        tb = tb.tb_next
    return {"status": "incomplete", "reason": type(exc).__name__, "locations": frames[-12:]}


def prior_gate(previous, accepted):
    candidate = revision()
    changed = set(git(ROOT, "diff", "--name-only", PLATFORM, candidate).decode().splitlines())
    require(changed <= ALLOWED, "Platform implementation changed; new gate required")
    previous = private_dir(previous)
    receipt = read_doc(private_file(previous / "receipt.json"))
    require(receipt["schema"] == "appsec.enrichment-acceptance.v1"
            and receipt["engine_commit"] == PLATFORM
            and receipt["status"] == "incomplete"
            and receipt["production_approved"] is False
            and receipt["review"]["status"] == "incomplete",
            "Expected exact incomplete enrichment receipt")
    require(receipt["historical"] == accepted_semantics(accepted, PLATFORM),
            "Historical semantic binding changed")
    gate = release_gate(previous, PLATFORM, reuse=previous / "gate")
    require(gate["status"] == "verified" and gate["verified_tests"] == 324
            and gate["verified_suites"] == 50, "Prior sealed regression gate differs")
    return {"status": "verified_historical_gate", "engine_commit": PLATFORM,
            "tests": 324, "suites": 50, "new_platform_gate": False,
            "head": receipt["historical"]["head"],
            "workspace_review_id": receipt["historical"]["workspace_review_id"],
            "original_receipt_sha256": receipt["historical"]["original_receipt_sha256"]}


def review(folder, gate, args):
    require(gate["head"] == args[-2] and gate["workspace_review_id"] == args[-1],
            "Requested review differs from historical scope")
    target = folder / "enriched"
    target.mkdir(mode=0o700)
    doc = enrich(target, *args, consent=True)
    require(doc["status"] == "verified_local_copy"
            and doc["original_receipt_sha256"] == gate["original_receipt_sha256"]
            and doc["matched_replay_cases"] == doc["semantic_observations"] == 6
            and doc["historical_receipts_preserved"] == 2 and doc["new_receipts"] == 1
            and all(doc[k] is True for k in ("source_unchanged", "session_unchanged", "catalog_unchanged"))
            and all(doc[k] == 0 for k in ("scanner_invocations", "model_requests", "external_writes", "automatic_decisions")),
            "Enriched copy differs from accepted scope")
    return doc


def r3(folder, python):
    folder.mkdir(mode=0o700)
    require(all(x["matches"] for x in child_dependencies(python).values()), "R3 pins differ")
    changes = git(ROOT, "diff", "--name-only", R3, DELIVERY).decode().splitlines()
    require(changes and all(p.startswith("docs/") for p in changes),
            "R3 delivery differs from tested code")
    stage = folder / "source"
    materialize(git(ROOT, "archive", "--format=tar", R3), stage)
    archive = verify_archive(stage, R3)
    temp = folder / "tmp"
    temp.mkdir(mode=0o700)
    results = []
    with worker_environment():
        env = dict(os.environ, PYTHONPATH=str(stage), TMPDIR=str(temp),
                   PYTHONDONTWRITEBYTECODE="1")
        for suite in SUITES:
            print("R3 " + suite, file=sys.stderr, flush=True)
            log = folder / (suite + ".log")
            with log.open("xb") as stream:
                try:
                    rc = subprocess.run([str(Path(python).absolute()), "-m", "unittest",
                                         "discover", "-s", "tests", "-p", suite + ".py", "-v"],
                                        cwd=stage, env=env, stdout=stream, stderr=subprocess.STDOUT,
                                        stdin=subprocess.DEVNULL, timeout=240, check=False).returncode
                except subprocess.TimeoutExpired:
                    rc = 124
            require(log.stat().st_size <= 4 * 1024 * 1024, "R3 test log exceeds budget")
            body = log.read_text(errors="replace")
            counts = re.findall(r"Ran (\d+) tests? in", body)
            count = int(counts[-1]) if counts else 0
            passed = rc == 0 and count > 0 and body.rstrip().endswith("\nOK")
            results.append({"suite": suite, "tests": count, "passed": passed, "exit_code": rc})
    total = sum(x["tests"] for x in results)
    good = sum(x["passed"] for x in results)
    verified = total == 136 and good == len(SUITES)
    return {"status": "verified_offline_r3" if verified else "incomplete",
            "tested_commit": R3, "delivery_commit": DELIVERY, "archive": archive,
            "tests_total": total, "suites_passed": good, "suites_total": len(SUITES),
            "suites": results, "production_approved": False,
            "limitations": ["historical_collaborator_base_not_current_platform",
                            "no_official_feed_acceptance", "not_integrated"]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("previous", "accepted-semantic", "job", "database", "session", "python"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--number", type=int, required=True)
    p.add_argument("--head", required=True)
    p.add_argument("--review-id", required=True)
    p.add_argument("--authorize-local-copy-publication", action="store_true", required=True)
    p.add_argument("--authorize-r3-offline", action="store_true", required=True)
    a = p.parse_args()
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="next-acceptance-", dir=private_dir(a.session.absolute().parent)))
    print("Evidence: " + str(folder), file=sys.stderr, flush=True)
    doc = {"schema": "appsec.next-acceptance.v1", "output": str(folder),
           "status": "incomplete", "production_approved": False,
           "new_platform_gate": False, "r3_merged": False}

    def check(name, fn):
        print("CHECK " + name, file=sys.stderr, flush=True)
        try:
            value = fn()
        except Exception as exc:
            value = failure(exc)
        persist(folder, name, value)
        doc[name] = value
        return value

    with worker_environment():
        gate = check("historical_gate", lambda: prior_gate(a.previous, a.accepted_semantic))
        if gate["status"] == "verified_historical_gate":
            check("review", lambda: review(folder, gate,
                    (a.job, a.database, a.session, a.repo, a.number, a.head, a.review_id)))
        else:
            doc["review"] = {"status": "blocked"}
        check("r3", lambda: r3(folder / "r3", a.python))
    if doc["review"]["status"] == "verified_local_copy" and doc["r3"]["status"] == "verified_offline_r3":
        doc["status"] = "verified_independent_stages"
    persist(folder, "receipt", doc)
    print(json.dumps(doc, indent=2))
    return 0 if doc["status"] == "verified_independent_stages" else 2


if __name__ == "__main__":
    raise SystemExit(main())
