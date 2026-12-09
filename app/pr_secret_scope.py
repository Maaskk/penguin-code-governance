"""Selected-path execution evidence, not a secret-clean or remediation verdict."""
import json
from pathlib import Path
from .secret_restrictions import validate_secret_sarif

MAX_SARIF = 8 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def present_paths(record):
    paths = record["secret_scope"]
    require(isinstance(paths, list) and 1 <= len(paths) <= 100
            and all(isinstance(p, str) and p for p in paths)
            and len(set(paths)) == len(paths), "Invalid selected secret scope")
    selected, omitted = record["selected"], record["omitted"]
    require(isinstance(selected, dict) and isinstance(omitted, dict)
            and not set(paths) & set(selected), "Restricted path selected for ordinary scan")
    present = {p for p, reason in omitted.items() if reason == "explicit_secret_scope_excluded"}
    require(present <= set(paths) and not any(p in omitted and p not in present for p in paths),
            "Invalid selected secret exclusion")
    require(type(record["secret_present_count"]) is int
            and record["secret_present_count"] == len(present), "Selected secret count mismatch")
    return present


def verify_side(folder, record):
    """Called after verifying the scan manifest and every artifact digest."""
    present = present_paths(record)
    count = record["secret_observations"]
    require(type(count) is int and 0 <= count <= 10000, "Invalid secret observation count")
    names = set(record["artifacts"])
    expected = {"secret.sarif", "secret.exitcode"}
    if not present:
        require(record["secret_status"] == "selected_scope_absent" and count == 0
                and not names & expected, "Absent scope must not fabricate scanner evidence")
        return
    require(record["secret_status"] == "selected_scope_scanned" and expected <= names,
            "Present scope requires recorded restricted scan")
    folder = Path(folder)
    with (folder / "secret.sarif").open("rb") as f:
        raw = f.read(MAX_SARIF + 1)
    require(0 < len(raw) <= MAX_SARIF, "Restricted scan artifact exceeds budget")
    with (folder / "secret.exitcode").open("rb") as f:
        require(f.read(16).strip() == b"0", "Restricted scan receipt failed")
    doc = validate_secret_sarif(json.loads(raw))
    results = doc["runs"][0]["results"]
    require(len(results) == count, "Secret observation count mismatch")
    require(all(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] in present
                for r in results), "Observation outside selected present scope")


def summarize(scans, head_observations):
    """Metadata-only comparison of execution scopes, not candidate identities."""
    base, head = scans["base"], scans["head"]
    require(base["secret_scope"] == head["secret_scope"], "Different selected secret scopes")
    b, h = present_paths(base), present_paths(head)
    require(b or h, "No selected paths present")
    require(type(head_observations) is int and head_observations == head["secret_observations"],
            "Restricted head report count mismatch")
    def side(record, paths):
        return {"execution": "selected_scope_scanned" if paths else "selected_scope_absent",
                "present_paths": len(paths), "absent_paths": len(record["secret_scope"]) - len(paths),
                "reported_observations": record["secret_observations"]}
    return {"schema": "appsec.pr-secret-scope.v1",
            "selected_paths": len(base["secret_scope"]),
            "base": side(base, b), "head": side(head, h),
            "added_selected_paths": len(h - b), "deleted_selected_paths": len(b - h),
            "common_selected_paths": len(b & h),
            "repository_coverage": "not_established",
            "candidate_comparison": "not_assessed",
            "automatic_closure": False, "review_required": True,
            "limitations": ["selected_tracked_text_files_only", "scanner_rules_may_skip_content",
                            "absence_not_clean_scan", "no_secret_identity_or_validity_claim"]}
