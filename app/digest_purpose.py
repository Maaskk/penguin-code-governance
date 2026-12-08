"""Baseline-first, local A3/A4 context for a narrow Java digest candidate.

Facts describe syntactic observations, not actual runtime data flow or purpose.
Trusted caller supplies an authorized immutable investigation. No model calls.
"""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

from .config_claims import verify_config_claim
from .java_flow_claims import verify_java_flow
from .source_evidence import EvidenceError, GitEvidence

KINDS = frozenset({"direct_return", "write_named_call_argument", "print_named_call_argument",
                   "other_call_argument", "digest_call_observed_use_unresolved"})


@contextmanager
def compiled_use_probe():
    helper = Path(__file__).with_name("java") / "ObserveDigestUse.java"
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["javac", "-proc:none", "-d", tmp, str(helper)],
                       check=True, capture_output=True, timeout=45)
        yield ("java", "-Xmx128m", "-cp", tmp, "ObserveDigestUse")


def observe_digest_use(checkout, investigation, command):
    """Read only the exact committed source and issue new bounded citations."""
    unknown = {"observation": "unknown", "status": "insufficient_evidence",
               "citations": [], "review_required": True}
    try:
        if investigation["status"] != "evidence_ready":
            return unknown
        binding = investigation["binding"]
        source = GitEvidence(checkout, investigation["commit"])
        path, sink = binding["source"], binding["sink_line"]
        if type(sink) is not int or sink < 1:
            return unknown
        evidence = list(investigation["evidence"].values())
        if not evidence or not all(source.verify(c) for c in evidence):
            return unknown
        anchor = next((c for c in evidence if c["path"] == path and
                       c["start"] <= sink <= c["end"]), None)
        if anchor is None:
            return unknown
        raw = source._git("cat-file", "blob", anchor["blob"])
        if hashlib.sha256(raw).hexdigest() != anchor["sha256"]:
            return unknown
        if b"\r" in raw.replace(b"\r\n", b"") or re.search(rb"\\u+[0-9a-fA-F]{4}", raw):
            return unknown
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "Input.java"
            target.write_bytes(raw)
            run = subprocess.run([*command, str(target), str(sink)], capture_output=True,
                                 text=True, timeout=15, check=True)
        fields = run.stdout.strip().split("\t")
        if len(fields) != 5 or fields[0] not in KINDS:
            return unknown
        if any(not re.fullmatch(r"[0-9]{1,9}", n) for n in fields[1:]):
            return unknown
        first, last, use_first, use_last = map(int, fields[1:])
        if not sink <= first <= last or last - first >= 80:
            return unknown
        cites = [source.lookup(path, first, last)]
        if fields[0] == "digest_call_observed_use_unresolved":
            if (use_first, use_last) != (0, 0):
                return unknown
        else:
            if not last <= use_first <= use_last or use_last - use_first >= 80:
                return unknown
            cites.append(source.lookup(path, use_first, use_last))
        if not all(source.verify(c) for c in cites):
            return unknown
        return {"observation": fields[0], "status": "syntactic_observation",
                "citations": cites, "review_required": True}
    except (EvidenceError, KeyError, AttributeError, TypeError, ValueError,
            OSError, subprocess.SubprocessError):
        return unknown


def baseline_context(checkout, investigation, resource_root, flow_command, use_command):
    """Run both mandatory verifiers; only investigate purpose after support.

    The facts object has a fixed vocabulary, suitable for designing a future
    public-only provider input. This function never dispatches it externally.
    """
    resource = verify_config_claim(checkout, investigation)
    flow = verify_java_flow(checkout, investigation, resource_root, flow_command)
    statuses = (resource["status"], flow["status"])
    if "contradicted" in statuses:
        gate = "baseline_contradicted"
    elif statuses != ("supported", "supported"):
        gate = "baseline_unresolved"
    elif resource.get("resource_classification") != "weak_digest_candidate":
        gate = "outside_weak_digest_scope"
    else:
        gate = "baseline_supported"
    use = None
    if gate == "baseline_supported":
        use = observe_digest_use(checkout, investigation, use_command)
    facts = {"resource_claim": statuses[0], "flow_claim": statuses[1],
             "baseline_gate": gate,
             "digest_use": use["observation"] if use else "not_examined",
             "security_purpose": "unresolved"}
    return {"schema": "appsec.digest-purpose-context.v1", "commit": investigation["commit"],
            "mode": "deterministic_baseline_context", "model_attempts": 0,
            "model_responses": 0, "review_required": True, "facts": facts,
            "baseline": {"verify_resource": resource, "verify_flow": flow},
            "additional_evidence": use,
            "A4": {"requirement": "v5.0.0-11.4.1", "status": "insufficient_evidence",
                   "review_required": True},
            "limitations": ["syntax_only", "first_lexical_reference_only",
                            "no_type_attribution_or_runtime_flow",
                            "no_security_purpose_or_compliance_verdict"]}
