"""Score fixed arms after independent truth is released. Never reads target source."""
import argparse
import hashlib
from itertools import combinations
import json
from pathlib import Path
import re
from statistics import median

ARMS = ("scanner_union", "improved_rule", "full_workflow")
LIMIT = 4 * 1024 * 1024
IDENT = re.compile(r"[a-zA-Z0-9_-]{1,80}")
DIGEST = re.compile(r"[a-f0-9]{64}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "Duplicate JSON member")
        out[key] = value
    return out


def read(path, expected=None):
    require(path.is_file() and not path.is_symlink(), "Expected a regular input file")
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    require(0 < len(raw) <= LIMIT, "Evaluation input exceeds budget")
    checksum = hashlib.sha256(raw).hexdigest()
    require(expected is None or checksum == expected, "Frozen input hash differs")
    return json.loads(raw, object_pairs_hook=unique), checksum


def identifier(value):
    return isinstance(value, str) and IDENT.fullmatch(value) is not None


def exact_map(rows, ids):
    require(isinstance(rows, dict) and set(rows) == ids, "Every arm must record every frozen case")


def score_case(truth, row):
    require(isinstance(row, dict) and set(row) == {"state", "groups", "claims", "timings_ms"}
            and row["state"] in ("complete", "incomplete"), "Invalid case status")
    labels, claims = truth["observations"], truth["claims"]
    require(isinstance(labels, dict) and 0 < len(labels) <= 64
            and all(identifier(key) and (value is None or identifier(value)) for key, value in labels.items()),
            "Invalid blind observation labels")
    require(isinstance(claims, dict) and len(claims) <= 128 and all(
        identifier(key) and value in ("supported", "unsupported", "unassessed") for key, value in claims.items()),
        "Invalid blind claim labels")

    groups, reported, timings = row["groups"], row["claims"], row["timings_ms"]
    require(isinstance(groups, list) and len(groups) <= 64 and isinstance(reported, list)
            and len(reported) <= 128 and isinstance(timings, dict) and len(timings) <= 12,
            "Case data exceeds budget")
    require(all(isinstance(group, list) and 1 <= len(group) <= 64 and all(map(identifier, group))
                for group in groups), "Invalid group")
    observed = [obs for group in groups for obs in group]
    require(len(observed) <= 64 and len(observed) == len(set(observed)), "Groups must be disjoint")
    require(all(map(identifier, reported)) and len(set(reported)) == len(reported), "Invalid claim list")
    require(all(identifier(reviewer) and type(ms) is int and 0 < ms <= 3600000
                for reviewer, ms in timings.items()), "Invalid reviewer time")
    positives = {entity for entity in labels.values() if entity is not None}
    found = {labels.get(obs) for obs in observed} - {None}
    pair_total = false_merges = 0
    for group in groups:
        for a, b in combinations(group, 2):
            if labels.get(a) is not None and labels.get(b) is not None:
                pair_total += 1
                false_merges += labels[a] != labels[b]
    return {"positive_findings": len(positives), "missed_findings": len(positives - found),
            "false_merges": false_merges, "assessed_merge_pairs": pair_total,
            "false_alert_locations": sum(obs in labels and labels[obs] is None for obs in observed),
            "unlabelled_alert_locations": sum(obs not in labels for obs in observed),
            "unsupported_claims": sum(claims.get(claim) == "unsupported" for claim in reported),
            "unassessed_claims": sum(claims.get(claim, "unassessed") == "unassessed" for claim in reported),
            "incomplete_cases": int(row["state"] == "incomplete")}


def evaluate(cohort, cohort_sha, oracle, arms):
    require(cohort.get("schema") == "penguin.blind-cohort.v1"
            and oracle.get("schema") == "penguin.blind-oracle.v1"
            and oracle.get("cohort_sha256") == cohort_sha, "Oracle and frozen cohort identity differ")
    cases = cohort["cases"]
    require(isinstance(cases, dict) and 0 < len(cases) <= 256
            and all(identifier(key) and isinstance(value, str) and DIGEST.fullmatch(value)
                    for key, value in cases.items()), "Invalid frozen case inventory")
    ids = set(cases)
    exact_map(oracle["cases"], ids)
    require(set(arms) == set(ARMS), "Exactly three comparison arms are required")
    for name, arm in arms.items():
        require(arm.get("schema") == "penguin.blind-arm.v1" and arm.get("arm") == name
                and arm.get("cohort_sha256") == cohort_sha
                and isinstance(arm.get("configuration_sha256"), str)
                and DIGEST.fullmatch(arm["configuration_sha256"]), "Arm identity or configuration differs")
        exact_map(arm["cases"], ids)
    totals = {name: {} for name in ARMS}
    pairs = {name: [] for name in ARMS}
    for key in sorted(ids):
        rows = {name: arms[name]["cases"][key] for name in ARMS}
        for name, row in rows.items():
            for metric, value in score_case(oracle["cases"][key], row).items():
                totals[name][metric] = totals[name].get(metric, 0) + value
        matched = set.intersection(*(set(row["timings_ms"]) for row in rows.values()))
        for name, row in rows.items():
            pairs[name].extend(row["timings_ms"][reviewer] for reviewer in sorted(matched))
    for name, measurements in pairs.items():
        totals[name]["matched_reviewer_case_trials"] = len(measurements)
        totals[name]["median_reviewer_ms"] = median(measurements) if measurements else None
    return {"schema": "penguin.blind-evaluation.v1", "cohort_sha256": cohort_sha,
            "cases": len(ids), "arms": totals,
            "independent_assemblage_requires_operator_evidence": True}


def freeze(root, selection):
    root = root.resolve(strict=True)
    require(root.is_dir() and isinstance(selection, dict) and 0 < len(selection) <= 256,
            "Expected a private source directory and bounded case selection")
    cases = {}
    seen = set()
    for key, value in selection.items():
        require(identifier(key) and isinstance(value, str) and len(value)<=512
                and not Path(value).is_absolute(), "Invalid case selection")
        path = root / value
        require(root in path.parents and path.resolve(strict=True)==path and path.is_file()
                and path not in seen, "Case must be a unique regular file beneath the source directory")
        seen.add(path)
        with path.open("rb") as stream:
            raw=stream.read(LIMIT+1)
        require(0<len(raw)<=LIMIT,"Case input exceeds byte budget")
        cases[key] = hashlib.sha256(raw).hexdigest()
    return {"schema":"penguin.blind-cohort.v1","cases":cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    locker = actions.add_parser("freeze")
    locker.add_argument("--root", type=Path, required=True)
    locker.add_argument("--selection", type=Path, required=True)
    locker.add_argument("--output", type=Path, required=True)
    scorer = actions.add_parser("score")
    scorer.add_argument("--cohort", type=Path, required=True)
    scorer.add_argument("--cohort-sha256", required=True)
    scorer.add_argument("--oracle", type=Path, required=True)
    scorer.add_argument("--oracle-sha256", required=True)
    scorer.add_argument("--arm-lock", type=Path, required=True,
                        help="JSON mapping of each arm to its approved pre-unblinding output SHA-256")
    for name in ARMS:
        scorer.add_argument("--"+name.replace("_","-"), type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "freeze":
            cohort = freeze(args.root, read(args.selection)[0])
            raw = (json.dumps(cohort, sort_keys=True, indent=2)+"\n").encode()
            with args.output.open("xb") as stream:
                stream.write(raw)
            print(json.dumps({"cohort_sha256":hashlib.sha256(raw).hexdigest(),"cases":len(cohort["cases"])}))
            return
        cohort, checksum = read(args.cohort, args.cohort_sha256)
        oracle, oracle_sha = read(args.oracle, args.oracle_sha256)
        locks, lock_sha = read(args.arm_lock)
        require(isinstance(locks,dict) and set(locks)==set(ARMS)
                and all(isinstance(value,str) and DIGEST.fullmatch(value) for value in locks.values()),
                "All arms must be sealed before scoring")
        result = evaluate(cohort, checksum, oracle,
                          {name:read(getattr(args,name), locks[name])[0] for name in ARMS})
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise SystemExit(f"Evaluation rejected ({type(exc).__name__}).") from None
    print(json.dumps(dict(result, oracle_sha256=oracle_sha, arm_lock_sha256=lock_sha), indent=2))


if __name__ == "__main__":
    main()
