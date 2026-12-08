"""Additional bounded receiver-declaration evidence for digest investigations.

The Java probe re-identifies the original digest use, not arbitrary write calls.
Results describe constructor spellings only, not runtime I/O or security purpose.
"""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

from .digest_purpose import baseline_context
from .source_evidence import EvidenceError, GitEvidence

KINDS = frozenset({"file_writer_constructor", "file_output_stream_constructor",
                   "string_writer_constructor", "byte_array_output_stream_constructor"})


@contextmanager
def compiled_receiver_probe():
    directory = Path(__file__).with_name("java")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["javac", "-proc:none", "-d", tmp,
                        str(directory/"ObserveDigestUse.java"),
                        str(directory/"InspectWriteReceiver.java")],
                       check=True, capture_output=True, timeout=45)
        yield ("java", "-Xmx128m", "-cp", tmp, "InspectWriteReceiver")


def inspect_write_receiver(checkout, investigation, command):
    unknown = {"observation": "unknown", "status": "insufficient_evidence",
               "citations": [], "review_required": True}
    try:
        if investigation["status"] != "evidence_ready":
            return unknown
        source = GitEvidence(checkout, investigation["commit"])
        binding = investigation["binding"]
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
            target = Path(tmp)/"Input.java"
            target.write_bytes(raw)
            run = subprocess.run([*command, str(target), str(sink)], capture_output=True,
                                 text=True, timeout=15, check=True)
        fields = run.stdout.strip().split("\t")
        if len(fields) != 5 or fields[0] not in KINDS:
            return unknown
        if any(not re.fullmatch(r"[0-9]{1,9}", n) for n in fields[1:]):
            return unknown
        start, end, use_start, use_end = map(int, fields[1:])
        if not 1 <= start <= end <= use_start <= use_end or not sink <= use_start:
            return unknown
        if end-start >= 80 or use_end-use_start >= 80:
            return unknown
        citations = [source.lookup(path, start, end), source.lookup(path, use_start, use_end)]
        if not all(source.verify(c) for c in citations):
            return unknown
        return {"observation": fields[0], "status": "syntactic_observation",
                "citations": citations, "review_required": True}
    except (EvidenceError, KeyError, AttributeError, TypeError, ValueError,
            OSError, subprocess.SubprocessError):
        return unknown


def investigate_destination(checkout, investigation, resource_root, flow_command,
                            use_command, receiver_command):
    """Baseline-first deterministic control; no provider or model decision."""
    baseline = baseline_context(checkout, investigation, resource_root, flow_command, use_command)
    facts = dict(baseline["facts"])
    receiver = None
    events = [{"event": "mandatory_baseline_completed", "origin": "local_policy",
               "gate": facts["baseline_gate"]},
              {"event": "digest_use_recorded", "origin": "local_policy",
               "observation": facts["digest_use"]}]
    if facts["baseline_gate"] == "baseline_supported" and facts["digest_use"] == "write_named_call_argument":
        events.append({"event": "tool_selected", "origin": "local_policy",
                       "tool": "inspect_write_receiver"})
        receiver = inspect_write_receiver(checkout, investigation, receiver_command)
        # The exact write-use citation must agree with the preceding observation.
        if receiver["status"] == "syntactic_observation":
            if receiver["citations"][-1]["id"] != baseline["additional_evidence"]["citations"][-1]["id"]:
                receiver = {"observation": "unknown", "status": "insufficient_evidence",
                            "citations": [], "review_required": True}
        events.append({"event": "tool_result", "tool": "inspect_write_receiver",
                       "status": receiver["status"], "observation": receiver["observation"]})
    facts["write_receiver"] = receiver["observation"] if receiver else "not_examined"
    events.append({"event": "review_required", "origin": "local_policy"})
    return {"schema": "appsec.digest-destination-context.v1",
            "commit": investigation["commit"], "mode": "deterministic_destination_control",
            "model_attempts": 0, "model_responses": 0, "review_required": True,
            "facts": facts, "baseline_context": baseline, "receiver_evidence": receiver,
            "events": events, "A4": baseline["A4"],
            "limitations": baseline["limitations"] + ["constructor_spelling_only",
                                                       "no_proof_of_destination_or_persistence"]}
