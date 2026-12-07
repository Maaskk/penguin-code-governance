"""Independent, conservative verification of a configuration value claim.

Checks a complete, simple Java properties resource. Does not verify dataflow,
classpath resolution, runtime overrides, cryptographic purpose or exploitability.
"""
import hashlib
import re

from .source_evidence import EvidenceError, GitEvidence

WEAK = frozenset({"MD2", "MD5", "SHA", "SHA1"})
ENTRY = re.compile(r"[ \t]*([A-Za-z0-9_.-]{1,128})[ \t]*[=:][ \t]*([A-Za-z0-9_./-]{1,256})")


def verify_config_claim(checkout, investigation):
    """Consume a trusted binding result; independently re-read its resource citation."""
    result = {"claim": "resource_value_matches_weak_digest_policy", "status": "insufficient_evidence",
              "reason": "incomplete_investigation", "citation_ids": [], "review_required": True}
    if investigation.get("status") != "evidence_ready":
        return result
    binding = investigation.get("binding", {})
    citation = investigation.get("evidence", {}).get("configuration")
    if not isinstance(citation, dict):
        return dict(result, reason="missing_resource_citation")
    try:
        source = GitEvidence(checkout, investigation["commit"])
        if (citation.get("path") != binding["resource"] or
                citation.get("sha256") != binding["resource_sha256"] or not source.verify(citation)):
            return dict(result, reason="resource_citation_invalid")
        text = citation["text"]
        key = binding["key"]
        reported = binding["analyzer_classification"]
    except (EvidenceError, KeyError, TypeError, UnicodeError):
        return dict(result, reason="resource_citation_invalid")
    if reported not in ("weak_digest_candidate", "outside_weak_list"):
        return dict(result, reason="unsupported_claim")
    # A citation can omit a later override. Require proof that the excerpt is the
    # entire file (GitEvidence omits a single final LF from its line representation).
    raw = text.encode("utf-8")
    full = next((b for b in (raw, raw + b"\n")
                 if hashlib.sha256(b).hexdigest() == citation["sha256"]), None)
    if citation["start"] != 1 or full is None:
        return dict(result, reason="partial_resource")
    text = full.decode("utf-8")
    if (not text.isascii() or "\r" in text.replace("\r\n", "") or
            any((ord(c) < 32 and c not in "\t\r\n") or ord(c) == 127 for c in text)):
        return dict(result, reason="unsupported_properties_syntax")
    values = {}
    for line in text.replace("\r\n", "\n").split("\n"):
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith(("#", "!")):
            continue
        match = ENTRY.fullmatch(line)
        if not match:
            return dict(result, reason="unsupported_properties_syntax")
        name, value = match.groups()
        if name in values:
            return dict(result, reason="duplicate_property")
        values[name] = value
    if key not in values:
        return dict(result, reason="property_not_found")
    actual = "weak_digest_candidate" if values[key].upper().replace("-", "") in WEAK else "outside_weak_list"
    return dict(result, status="supported" if actual == reported else "contradicted",
                reason="resource_policy_match" if actual == reported else "resource_policy_mismatch",
                citation_ids=[citation["id"]], resource_classification=actual,
                reported_classification=reported)
