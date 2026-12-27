"""Evidence and routing policy shared by the CI worker and review server."""
import collections
import hashlib
import json

if __package__:
    from .vulnerability_metadata import summarize
else:
    from vulnerability_metadata import summarize

FAMILIES = {("semgrep", "classroom-console"): "console-output", ("pmd", "SystemPrintln"): "console-output",
            ("codeql", "java/penguin-classroom-console"): "console-output",
            ("bandit", "B101"): "assert-check", ("semgrep", "review-python-assert"): "assert-check",
            ("bandit", "B324"): "hash-policy", ("semgrep", "review-md5"): "hash-policy",
            ("semgrep", "weak-java-digest"): "hash-policy", ("pmd", "WeakDigestLiteral"): "hash-policy"}
# OWASP ASVS 5.0.0 release, English V11 source. This record describes applicability.
HASH_REQUIREMENT = {
    "id": "v5.0.0-11.4.1", "level": 1,
    "source": "https://github.com/OWASP/ASVS/blob/5cf9b032440be53ce345ab3c130fda46ba1ce7a2/5.0/en/0x20-V11-Cryptography.md#L66",
    "source_sha256": "a64f3f2dc6f53565dfba66e40fd336b50eab6cdb530c2791f62db8b58202bacf",
}
LEVELS = ("error", "warning", "note")


def deduplicate(rows):
    groups = collections.defaultdict(list)
    for i, row in enumerate(rows):
        rule = row["rule"].split(".")[-1]
        family = FAMILIES.get((row["tool"].lower(), rule), row["tool"] + "/" + row["rule"])
        # Without a location there is no evidence of a shared occurrence.
        marker = str(i) if not row["line"] or row["file"] == "(unspecified)" else ""
        groups[(row["file"], row["line"], family, marker)].append(row)
    # Two alerts from one engine at a shared line leave the cross-tool pairing ambiguous.
    # Keep every occurrence separately addressable until a reviewer resolves identity.
    separated = {}
    for key, evidence in groups.items():
        engines = {row["tool"].lower() for row in evidence}
        if len(engines) == len(evidence) or not all("source_ref" in row for row in evidence):
            separated[key] = evidence
            continue
        for row in evidence:
            ref = (row["tool"], row["source_ref"], row["location_index"])
            separated[(*key[:3], ("ambiguous", *ref))] = [row]
    return separated


def evaluate(evidence):
    levels = {row["severity"] for row in evidence}
    priority = next((v for v in LEVELS if v in levels), "unknown")
    return priority, len(levels) > 1 or priority == "unknown"


def audit(report):
    groups = deduplicate(report["findings"])
    reviews = []
    for location, evidence in groups.items():
        file, line, family, marker = location
        ambiguous = isinstance(marker, tuple)
        priority, needs_review = evaluate(evidence)
        signature = [report["repo"], report["commit"], location, sorted((e["tool"],e["rule"],e["severity"]) for e in evidence)]
        key = hashlib.sha256(json.dumps(signature).encode()).hexdigest()[:24]
        reviews.append(dict(id=key,file=file,line=line,family=family,evidence=evidence,priority=priority,
                            needs_review=needs_review or ambiguous or report.get("snapshot_scope")=="public_owasp_digest_cohort",asvs_topic="ASVS v5.0.0-11.4.1" if family=="hash-policy" else None))
        metadata = summarize(evidence)
        if metadata:
            reviews[-1]["taxonomy"] = metadata
        if family == "hash-policy" and all(r.get("source_ref") for r in evidence):
            reviews[-1]["asvs_assessment"] = {
                **HASH_REQUIREMENT, "status": "insufficient_evidence",
                "question": "Does this application rely on this digest for a cryptographic security property?",
                "evidence_refs": sorted({r["source_ref"] for r in evidence})}
        if ambiguous:
            reviews[-1]["correlation"] = "ambiguous_same_line"
        elif len(evidence) > 1 and all("source_ref" in r for r in evidence):
            reviews[-1]["correlation"] = "candidate_shared_location"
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
            if row.get("source_citation_id"):
                lines.append("  Source citation: "+row["source_citation_id"])
        if review.get("correlation") == "ambiguous_same_line":
            lines.append("Multiple observations share this location. Their relationship needs review.")
        if review["asvs_topic"]:
            lines.append("Manual verification: " + review["asvs_topic"] + ". Determine the actual purpose of the digest.")
        if assessment := review.get("asvs_assessment"):
            lines.append(f"Applicability: {assessment['status']}. {assessment['question']}")
            lines.append(f"Requirement source: {assessment['source']}")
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
            results.append({"kind": f.get("result_kind","fail"), "ruleId": f["rule"], "level": f["severity"] if f["severity"] in LEVELS else "none",
                            "message": {"text": f["message"]}, "locations": [{"physicalLocation": location}]})
        runs.append({"tool": {"driver": {"name": tool}}, "results": results,
                     "invocations": [{"executionSuccessful": status == "complete"}]})
    return {"version": "2.1.0", "runs": runs}
