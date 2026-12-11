"""Read-only projection of one explicitly vetted public benchmark receipt."""
import hashlib
import json
import re
from pathlib import Path

PUBLIC_DIGEST = "c0510f9b70e0148cafbd2f17dda7b54028c173c48760d93a8695e5333c97777c"
PUBLIC_FILE = Path(__file__).resolve().parents[2] / "docs/course/public-baseline.json"
CASE_PATTERN = r"^[0-9a-f]{24}$"


def digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(data).hexdigest()


def project(receipt):
    # Only this independently replayed, reviewed public snapshot is admitted.
    # A digest chosen by a caller is never an admission decision.
    if digest(receipt) != PUBLIC_DIGEST or receipt["schema"] != "appsec.sast-feedback-baseline.v1":
        raise ValueError("unadmitted_receipt")
    cases = {}
    for row in receipt["rows"]:
        before, after = row["V1"], row["V2"]
        if not row["replay_verified"] or digest(row["external_feedback"]) != row["feedback_sha256"]:
            raise ValueError("unverified_feedback")
        cases[row["case"]] = {
            "case_id": row["case"], "priority": before["priority"],
            "levels": {item["tool"]: item["severity"] for item in before["scanner_observations"]},
            "source_status": after["source_evidence_status"], "asvs": after["applicability"],
            "review_required": after["review_required"],
        }
    return cases


def load_cases():
    with PUBLIC_FILE.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("oversize_receipt")
    return project(json.loads(raw))


def lookup(cases, case_id, expected_digest):
    if expected_digest != PUBLIC_DIGEST:
        raise ValueError("receipt_mismatch")
    if not re.fullmatch(CASE_PATTERN, case_id) or case_id not in cases:
        raise ValueError("unknown_case")
    return cases[case_id]
