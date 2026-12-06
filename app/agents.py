"""Evidence and routing policy shared by the CI worker and review server."""
import collections
import hashlib
import json

FAMILIES = {"B101": "assert-check", "review-python-assert": "assert-check",
            "B324": "hash-policy", "review-md5": "hash-policy",
            "weak-java-digest": "hash-policy", "WeakDigestLiteral": "hash-policy"}
LEVELS = ("error", "warning", "note")


def deduplicate(rows):
    groups = collections.defaultdict(list)
    for i, row in enumerate(rows):
        rule = row["rule"].split(".")[-1]
        family = FAMILIES.get(rule, row["tool"] + "/" + row["rule"])
        # Without a location there is no evidence of a shared occurrence.
        marker = str(i) if not row["line"] or row["file"] == "(unspecified)" else ""
        groups[(row["file"], row["line"], family, marker)].append(row)
    return groups


def evaluate(evidence):
    levels = {row["severity"] for row in evidence}
    priority = next((v for v in LEVELS if v in levels), "unknown")
    return priority, len(levels) > 1 or priority == "unknown"


def audit(report):
    groups = deduplicate(report["findings"])
    reviews = []
    for location, evidence in groups.items():
        file, line, family, _ = location
        priority, needs_review = evaluate(evidence)
        signature = [report["repo"], report["commit"], location, sorted((e["tool"],e["rule"],e["severity"]) for e in evidence)]
        key = hashlib.sha256(json.dumps(signature).encode()).hexdigest()[:24]
        reviews.append(dict(id=key,file=file,line=line,family=family,evidence=evidence,priority=priority,
                            needs_review=needs_review,asvs_topic="ASVS v5.0.0-11.4.1" if family=="hash-policy" else None))
    report["reviews"] = reviews
    report["trace"] = [
        dict(agent="Lanceur-Analyseurs",tools=report["tools"],route="compare available evidence"),
        dict(agent="Déduplicateur",input=len(report["findings"]),output=len(reviews)),
        dict(agent="Évaluateur-Sévérité",review_queue=[r["id"] for r in reviews if r["needs_review"]]),
        dict(agent="Rédacteur-ASVS",mapped=sum(bool(r["asvs_topic"]) for r in reviews))]
    return report


def markdown(report):
    lines = ["# " + report["title"], "", "Revision: " + report["commit"], "",
             ", ".join(f"{k}: {v}" for k,v in report["tools"].items())]
    for review in report["reviews"]:
        lines.extend(["", f"## {review['file']}:{review['line']}", "Priority: " + review["priority"]])
        for row in review["evidence"]:
            lines.append(f"* {row['tool']} ({row['rule']}): {row['severity']}, {row['state']}")
        if review["asvs_topic"]:
            lines.append("Manual verification: " + review["asvs_topic"] + ". Determine the actual purpose of the digest.")
        if review.get("decision"):
            d = review["decision"]
            lines.append(f"Reviewer decision: {d['status']} ({d['priority']}). {d['reason']}")
            if d.get("reviewer"):
                lines.append("Reviewed by: " + d["reviewer"])
        elif review["needs_review"]:
            lines.append("Awaiting human review.")
    return "\n".join(lines) + "\n"


def sarif(report):
    runs = []
    for tool, status in report["tools"].items():
        results = []
        for f in report["findings"]:
            if f["tool"] != tool:
                continue
            location = {"artifactLocation": {"uri": f["file"]}}
            if f["line"] > 0:
                location["region"] = {"startLine": f["line"]}
            results.append({"ruleId": f["rule"], "level": f["severity"] if f["severity"] in LEVELS else "none",
                            "message": {"text": f["message"]}, "locations": [{"physicalLocation": location}]})
        runs.append({"tool": {"driver": {"name": tool}}, "results": results,
                     "invocations": [{"executionSuccessful": status == "complete"}]})
    return {"version": "2.1.0", "runs": runs}
