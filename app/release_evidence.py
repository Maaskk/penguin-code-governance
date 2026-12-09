"""Seal and independently verify local release gate evidence.

Local consistency only: a trusted operator can rewrite all bytes. No signature,
deployment, production approval, scanner attestation or remote API calls.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

SCHEMA = "appsec.release-evidence.v1"
MAX_SUMMARY = 2 * 1024 * 1024
MAX_LOG = 4 * 1024 * 1024
MAX_MANIFEST = 256 * 1024
SHA = re.compile(r"[0-9a-f]{40}")
SUITE = re.compile(r"test_[a-z0-9_]{1,80}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def private_root(folder):
    p = Path(folder).absolute()
    require(p.is_dir() and not p.is_symlink() and not p.stat().st_mode & 0o077,
            "Private evidence directory required")
    return p


def read(folder, name, limit):
    require(Path(name).name == name and name not in (".", ".."), "Invalid evidence name")
    p = folder / name
    require(p.is_file() and not p.is_symlink() and not p.stat().st_mode & 0o077
            and 0 < p.stat().st_size <= limit, "Bounded private evidence required")
    with p.open("rb") as f:
        data = f.read(limit + 1)
    require(0 < len(data) <= limit, "Evidence exceeds byte limit")
    return data


def identity(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def build(folder, expected_commit, expected_suites):
    folder = private_root(folder)
    require(isinstance(expected_commit, str) and SHA.fullmatch(expected_commit),
            "Expected engine commit required")
    require(isinstance(expected_suites, (list, tuple)) and 1 <= len(expected_suites) <= 100
            and all(isinstance(s, str) and SUITE.fullmatch(s) for s in expected_suites)
            and len(set(expected_suites)) == len(expected_suites), "Invalid expected suite inventory")
    raw = read(folder, "summary.json", MAX_SUMMARY)
    summary = json.loads(raw)
    require(summary["schema"] == "appsec.pr-acceptance.v1"
            and summary["engine_commit"] == expected_commit
            and summary["status"] in ("offline_checks_passed", "pr_checks_passed")
            and type(summary["model_requests"]) is int and summary["model_requests"] == 0
            and type(summary["external_writes"]) is int and summary["external_writes"] == 0
            and summary["production_approved"] is False, "Gate identity or result mismatch")
    rows = summary["tests"]
    require(isinstance(rows, list) and [r["suite"] for r in rows] == list(expected_suites),
            "Missing, reordered or unexpected suites")
    logs = []
    total = 0
    for row in rows:
        name = row["suite"] + ".log"
        require(row["status"] == "passed" and type(row["tests"]) is int and row["tests"] > 0
                and type(row["skipped"]) is int and row["skipped"] == 0
                and row["log"] == name, "Failed, skipped or invalid suite")
        data = read(folder, name, MAX_LOG)
        body = data.decode("utf-8", errors="strict")
        # Do not trust only the summary or a substring matching "OK".
        # The gate uses verbose unittest discover, one terminal result per log.
        runs = re.findall(r"(?m)^Ran (\d+) tests? in [^\n]+\n", body)
        require(len(runs) == 1 and int(runs[0]) == row["tests"]
                and body.rstrip().endswith("\nOK")
                and not re.search(r"(?m)^(?:FAILED|FAIL:|ERROR:)", body)
                and not re.search(r"(?m)^.* \.\.\. skipped\b", body),
                "Unittest log does not establish the reported pass")
        logs.append({"suite": row["suite"], "tests": row["tests"], **identity(data)})
        total += row["tests"]
    dojo = summary["defectdojo"]
    require(dojo["status"] == "accepted_artifact_dry_run_verified"
            and dojo["consolidated_pilot_dry_run_verified"] is True
            and dojo["remote_reads"] == dojo["remote_writes"] == 0
            and [p["tool"] for p in dojo["plans"]] == ["semgrep", "bandit", "pmd"],
            "Accepted export dry-run evidence missing")
    rec = summary["recovery"]
    require(rec["status"] == "verified" and rec["backup_integrity"] == "ok"
            and all(rec[k] is True for k in ("restored_identity_matches", "source_unchanged",
                                            "cross_scope_denied", "receipt_views_verified"))
            and rec["production_approved"] is False, "Workspace recovery evidence missing")
    result = {"schema": SCHEMA, "engine_commit": expected_commit, "summary": identity(raw),
            "suites": logs, "tests_passed": total, "suites_passed": len(logs), "skipped": 0,
            "recovery": "verified_local_synthetic_workspace",
            "defectdojo": "verified_dry_run_only", "production_approved": False,
            "limitations": ["local_consistency_not_attestation", "no_production_approval",
                            "no_live_defectdojo_claim", "not_full_volume_recovery",
                            "not_scanner_execution_attestation"]}
    # Older accepted manifests lack this optional extension; reconstruct unchanged.
    if "collaboration_recovery" in summary:
        drill=summary["collaboration_recovery"]
        require(drill["status"]=="verified" and drill["events_before"]==7 and drill["events_after"]==8
                and all(drill[k] is True for k in ("decision_preserved","evidence_request_preserved",
                    "submission_replay_verified","stale_edit_rejected","cross_scope_denied",
                    "viewer_write_denied","source_unchanged","checkpoint_unchanged"))
                and drill["production_approved"] is False and drill["mode"]=="synthetic_in_process_api",
                "Collaboration recovery evidence incomplete")
        result["collaboration_recovery"]="verified_synthetic_human_workflow"
    if "release_rehearsal" in summary:
        drill=summary["release_rehearsal"]
        require(drill["status"]=="verified" and drill["candidate_commit"]==expected_commit
                and SHA.fullmatch(drill["previous_commit"]) and drill["previous_commit"]!=expected_commit
                and drill["events_before"]==8 and drill["events_after"]==9
                and all(drill[k] is True for k in ("candidate_view_verified","previous_view_verified",
                    "forward_view_verified","source_unchanged","checkpoint_unchanged","cross_scope_denied","receipt_views_verified"))
                and drill["mode"]=="isolated_packaged_python_test_client"
                and all(drill[k] is False for k in ("production_approved","docker_build_verified","service_cutover_performed")),
                "Release rehearsal evidence incomplete")
        result["release_rehearsal"]="verified_packaged_python_rollback_rehearsal"
    return result


def seal(folder, expected_commit, expected_suites):
    folder = private_root(folder)
    receipt = build(folder, expected_commit, expected_suites)
    data = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
    require(len(data) <= MAX_MANIFEST, "Evidence manifest exceeds budget")
    # Never overwrite a historical manifest. Interrupted publication fails verification.
    fd = os.open(folder / "release-evidence.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return receipt


def verify(folder, expected_commit, expected_suites):
    folder = private_root(folder)
    raw = read(folder, "release-evidence.json", MAX_MANIFEST)
    receipt = json.loads(raw)
    expected = build(folder, expected_commit, expected_suites)
    require(receipt == expected, "Release evidence differs")
    return expected


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory", type=Path, required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--suite", action="append", required=True)
    a = p.parse_args()
    try:
        result = verify(a.directory, a.commit, a.suite)
    except (ValueError, OSError, TypeError, KeyError, AttributeError) as exc:
        print(json.dumps({"status": "incomplete", "reason": type(exc).__name__,
                          "production_approved": False}))
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
