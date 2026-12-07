"""Score location annotations, not file-level vulnerability labels.

Unknown alerts and unresolved locations are never silently counted as negatives.
"""
from collections import Counter

LABELS = {"positive", "negative", "unresolved"}


def index_oracle(manifest, oracle):
    """Require every source to have an annotation record and bind it to its hash."""
    expected = {r["file"]: r["sha256"] for r in manifest}
    if len(expected) != len(manifest) or not expected:
        raise ValueError("Invalid source manifest")
    seen = set()
    index = {}
    labels = {}
    for record in oracle["files"]:
        name = record["file"]
        if name in seen or name not in expected or record["sha256"] != expected[name]:
            raise ValueError("Oracle source identity mismatch")
        if not isinstance(record.get("review_note"), str) or not record["review_note"].strip():
            raise ValueError("Source review note required")
        seen.add(name)
        for entry in record["locations"]:
            lines = entry["lines"]
            label = entry["label"]
            if (label not in LABELS or not isinstance(lines, list) or not lines or
                    any(type(n) is not int or n < 1 for n in lines) or
                    len(set(lines)) != len(lines) or not isinstance(entry.get("reason"), str) or
                    not entry["reason"].strip()):
                raise ValueError("Invalid location annotation")
            key = (name, min(lines))
            for n in lines:
                if (name, n) in index:
                    raise ValueError("Overlapping location annotations")
                index[name, n] = key
            labels[key] = label
    if seen != set(expected):
        raise ValueError("Oracle does not cover every source file")
    return index, labels


def score(index, labels, rows):
    """Match exact file/line against predeclared acceptable lines for each site."""
    predicted = set()
    unmatched = Counter()
    for row in rows:
        location = (row["file"], row["line"])
        if location in index:
            predicted.add(index[location])
        else:
            unmatched[location] += 1
    actual = {label: {k for k, v in labels.items() if v == label} for label in LABELS}
    tp = len(actual["positive"] & predicted)
    fn = len(actual["positive"] - predicted)
    fp = len(actual["negative"] & predicted)
    tn = len(actual["negative"] - predicted)
    unresolved = len(actual["unresolved"] & predicted)
    unknown = unresolved + len(unmatched)
    decided = tp + fp
    return {"raw_observations": len(rows), "matched_distinct_sites": len(predicted),
            "tp": tp, "fp": fp, "fn": fn, "tn_annotated_sites_only": tn,
            "unresolved_sites": len(actual["unresolved"]), "alerted_unresolved_sites": unresolved,
            "unmatched_distinct_locations": len(unmatched),
            "unmatched": [{"file": f, "line": n, "observations": count}
                          for (f, n), count in sorted(unmatched.items())],
            "precision_on_labeled_alerts": tp / decided if decided else None,
            "precision_lower_bound_over_observed_locations": tp / (decided + unknown) if decided + unknown else None,
            "recall_on_labeled_positive_sites": tp / (tp + fn) if tp + fn else None,
            "complete_location_classification": not unknown and not actual["unresolved"],
            "missed_labeled_sites": [{"file": f, "line": n} for f, n in sorted(actual["positive"] - predicted)]}
