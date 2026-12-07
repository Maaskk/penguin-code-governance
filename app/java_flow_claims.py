"""Independently check a narrow syntactic local-flow witness against immutable Git.

No target build, type attribution, runtime classpath resolution or exploitability proof.
"""
from contextlib import contextmanager
import hashlib
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile

from .source_evidence import EvidenceError, GitEvidence


@contextmanager
def compiled_verifier():
    """Compile only the trusted verifier, once per local evaluation."""
    helper = Path(__file__).with_name("java") / "VerifyDigestFlow.java"
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["javac", "-proc:none", "-d", tmp, str(helper)],
                       check=True, capture_output=True, timeout=45)
        yield ("java", "-Xmx128m", "-cp", tmp, "VerifyDigestFlow")


def verify_java_flow(checkout, investigation, resource_root, command):
    result = {"claim": "local_java_configuration_flow", "status": "insufficient_evidence",
              "reason": "incomplete_investigation", "review_required": True, "citation_ids": []}
    if investigation.get("status") != "evidence_ready":
        return result
    try:
        binding = investigation["binding"]
        source = GitEvidence(checkout, investigation["commit"])
        path = binding["source"]
        lines = [binding[k] for k in ("load_line", "read_line", "sink_line")]
        if any(type(n) is not int or n < 1 for n in lines):
            return dict(result, reason="invalid_flow_lines")
        root = PurePosixPath(resource_root)
        resource = PurePosixPath(binding["resource"])
        if root.is_absolute() or ".." in root.parts or resource.is_absolute() or ".." in resource.parts:
            return dict(result, reason="invalid_resource_scope")
        relative = resource.relative_to(root).as_posix()
        evidence = investigation["evidence"]
        citations = [c for c in evidence.values() if c.get("path") == path]
        config = evidence["configuration"]
        if (not citations or config.get("path") != binding["resource"] or
                config.get("sha256") != binding["resource_sha256"] or not source.verify(config) or
                not all(source.verify(c) for c in citations) or
                not all(any(c["start"] <= n <= c["end"] for c in citations) for n in lines)):
            return dict(result, reason="flow_citation_invalid")
        c = citations[0]
        raw = source._git("cat-file", "blob", c["blob"])
        if hashlib.sha256(raw).hexdigest() != c["sha256"]:
            return dict(result, reason="source_digest_mismatch")
        # Git evidence uses LF line indices; Java treats bare CR differently.
        if b"\r" in raw.replace(b"\r\n", b"") or re.search(rb"\\u+[0-9a-fA-F]{4}", raw):
            return dict(result, reason="unsupported_source_line_encoding")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "Input.java"
            target.write_bytes(raw)
            run = subprocess.run([*command, str(target), *map(str, lines), binding["key"], relative],
                                 capture_output=True, text=True, timeout=15, check=True)
        status, sep, reason = run.stdout.strip().partition(":")
        if not sep or status not in ("supported", "contradicted", "insufficient_evidence") or not re.fullmatch(r"[a-z_]{1,80}", reason):
            return dict(result, reason="invalid_verifier_response")
        return dict(result, status=status, reason=reason,
                    citation_ids=[*(c["id"] for c in citations), config["id"]])
    except (EvidenceError, KeyError, AttributeError, TypeError, ValueError, UnicodeError):
        return dict(result, reason="flow_citation_invalid")
    except (OSError, subprocess.SubprocessError):
        return dict(result, reason="java_verifier_unavailable")
