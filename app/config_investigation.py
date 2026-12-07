"""Bind a trusted configuration-analysis artifact to immutable Git evidence.

This verifies provenance correspondence, not Java flow or exploitability.
The caller authorizes the commit, artifact digest and exact source/resource scope.
"""
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

from .investigation import Target, investigate
from .source_evidence import OID

MAX_ARTIFACT = 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}\Z")


class ConfigBindingError(ValueError):
    pass


@dataclass(frozen=True)
class ConfigScope:
    commit: str
    artifact_sha256: str
    sources: frozenset[str]
    resources: dict[str, tuple[int, int]]


def _decode(field):
    if re.search(r"%(?!25|09|0A|0D)", field):
        raise ConfigBindingError("Invalid analyzer field escape")
    return re.sub(r"%(25|09|0A|0D)", lambda m: bytes.fromhex(m[1]).decode(), field)


def read_bindings(artifact, expected_sha256):
    if not isinstance(expected_sha256, str) or not HEX.fullmatch(expected_sha256):
        raise ConfigBindingError("Invalid trusted artifact digest")
    with Path(artifact).open("rb") as stream:
        raw = stream.read(MAX_ARTIFACT + 1)
    if len(raw) > MAX_ARTIFACT or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ConfigBindingError("Configuration artifact size or digest mismatch")
    try:
        rows = raw.decode("utf-8").splitlines()
    except UnicodeError as exc:
        raise ConfigBindingError("Configuration artifact is not UTF-8") from exc
    return rows


def plan_binding(scope, artifact, row_index):
    if not isinstance(scope.commit, str) or not OID.fullmatch(scope.commit):
        raise ConfigBindingError("Invalid trusted commit")
    rows = read_bindings(artifact, scope.artifact_sha256)
    if type(row_index) is not int or not 0 <= row_index < len(rows):
        raise ConfigBindingError("Invalid binding row index")
    fields = [_decode(f) for f in rows[row_index].split("\t")]
    if len(fields) != 8:
        raise ConfigBindingError("Invalid binding field count")
    source, sink, load, read, resource, digest, key, classification = fields
    if source not in scope.sources or resource not in scope.resources:
        raise ConfigBindingError("Binding path outside authorized scope")
    if (not HEX.fullmatch(digest) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", key) or
            classification not in ("weak_digest_candidate", "outside_weak_list") or
            any(not re.fullmatch(r"[1-9][0-9]{0,8}", n) for n in (sink, load, read))):
        raise ConfigBindingError("Invalid or unsupported binding metadata")
    sink, load, read = map(int, (sink, load, read))
    if not load <= read <= sink:
        raise ConfigBindingError("Inconsistent source line order")
    if sink - load < 20:
        targets = [Target("source-flow", "source", source, load, sink)]
    else:
        targets = [Target(f"source-{n}", "source", source, n, n)
                   for n in sorted({load, read, sink})]
    start, end = scope.resources[resource]
    targets.append(Target("configuration", "configuration", resource, start, end))
    binding = dict(artifact_sha256=scope.artifact_sha256, row_index=row_index,
                   source=source, sink_line=sink, load_line=load, read_line=read,
                   resource=resource, resource_sha256=digest, key=key,
                   analyzer_classification=classification)
    return targets, binding


def finalize_binding(result, binding):
    digest, key = binding["resource_sha256"], binding["key"]
    citation = result["evidence"].get("configuration")
    if citation and citation["sha256"] != digest:
        raise ConfigBindingError("Resource digest differs from analyzer observation")
    # Only check a plain key's visible spelling. This is not a Java Properties
    # parser: escapes, continuations, duplicate keys and overlays need review.
    if citation and not any(re.match(r"^\s*" + re.escape(key) + r"\s*[=:]", line)
                            for line in citation["text"].splitlines()):
        result.update(status="needs_review", reason="property_key_not_visible")
    result["binding"] = binding
    return result


def investigate_binding(checkout, scope, artifact, row_index):
    targets, binding = plan_binding(scope, artifact, row_index)
    return finalize_binding(investigate(checkout, scope.commit, targets), binding)
