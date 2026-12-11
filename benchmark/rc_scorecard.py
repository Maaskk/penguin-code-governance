"""Project an existing OpenSSF Scorecard JSON into a separate offline hygiene report."""
import argparse
import json
from pathlib import Path
import re

from benchmark.rc_blind_evaluation import read

REPO = re.compile(r"github\.com/[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+")
REVISION = re.compile(r"[a-f0-9]{40}")
CHECK_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}")


def project(document, repository, revision, artifact_sha256):
    if not REPO.fullmatch(repository) or not REVISION.fullmatch(revision):
        raise ValueError("Select the exact GitHub repository and revision")
    subject = document["repo"]
    if subject["name"] != repository or subject["commit"] != revision:
        raise ValueError("Scorecard report scope differs")
    rows = document["checks"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
        raise ValueError("Scorecard check inventory exceeds budget")
    results = {}
    for row in rows:
        name, score = row["name"], row["score"]
        if not CHECK_NAME.fullmatch(name) or name in results or type(score) is not int or not -1 <= score <= 10:
            raise ValueError("Invalid Scorecard check")
        results[name] = None if score == -1 else score
    return {"schema": "penguin.repository-hygiene.v1", "repository": repository, "revision": revision,
            "source_sha256": artifact_sha256, "source": "operator_supplied_scorecard_report",
            "results": dict(sorted(results.items())), "freshness_verified": False,
            "scanner_invocations": 0, "release_policy_decision": None}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--revision", required=True)
    a = p.parse_args()
    try:
        doc, digest = read(a.report, a.sha256)
        result = project(doc, a.repo, a.revision, digest)
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as exc:
        raise SystemExit(f"Hygiene report rejected ({type(exc).__name__}).") from None
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
