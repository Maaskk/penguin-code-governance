"""Bridge trusted scanner artifacts to bounded source investigations.

The caller must authenticate the scan-to-commit association and authorize the
path mapping. An artifact digest alone does not establish scanner provenance.
"""
from dataclasses import dataclass
from pathlib import Path
import re

from .investigation import Target, investigate
from .review import read_scan
from .source_evidence import OID


@dataclass(frozen=True)
class ScanScope:
    commit: str
    tool: str
    artifact_sha256: str
    paths: dict[str, str]


class ScanBindingError(ValueError):
    pass


def _read(scope, artifact):
    if (not isinstance(scope.commit, str) or not OID.fullmatch(scope.commit) or
            not isinstance(scope.tool, str) or not re.fullmatch(r"[a-z0-9_-]{1,48}", scope.tool) or
            not isinstance(scope.artifact_sha256, str) or
            not re.fullmatch(r"[0-9a-f]{64}", scope.artifact_sha256)):
        raise ScanBindingError("Invalid trusted scan identity")
    rows, receipt = read_scan(Path(artifact))
    if receipt["sha256"] != scope.artifact_sha256:
        raise ScanBindingError("Artifact digest mismatch")
    if receipt["issues"]:
        raise ScanBindingError("Incomplete or malformed scanner artifact")
    return rows


def plan_observation(scope, artifact, source_ref, location_index):
    """Select an observation from raw SARIF; never trust a caller-supplied line.

    Local deterministic replay only. The source path is selected through the
    trusted exact mapping, never from model output or a raw URI alone.
    """
    if (not isinstance(source_ref, str) or type(location_index) is not int or
            location_index < 0):
        raise ScanBindingError("A concrete observation location is required")
    rows = _read(scope, artifact)
    matches = [r for r in rows if r["source_ref"] == source_ref and
               r["location_index"] == location_index]
    if len(matches) != 1:
        raise ScanBindingError("Observation identity not found or ambiguous")
    row = matches[0]
    if row["result_kind"] != "fail" or row["line"] < 1:
        raise ScanBindingError("Observation is not a located failure")
    path = scope.paths.get(row["file"])
    if not isinstance(path, str):
        raise ScanBindingError("Scanner path is outside authorized scope")
    line = row["line"]
    target = Target("scanner-location", "source", path, max(1, line - 3), line)
    observation = {
        "tool": scope.tool, "artifact_sha256": scope.artifact_sha256,
        "source_ref": source_ref, "location_index": location_index,
        "scanner_file": row["file"], "source_path": path, "line": line,
        "rule": row["rule"], "severity": row["severity"],
        "severity_source": row["severity_source"],
        "raw_severity": row["raw_severity"],
    }
    return [target], observation


def investigate_observation(checkout, scope, artifact, source_ref, location_index):
    targets, observation = plan_observation(scope, artifact, source_ref, location_index)
    result = investigate(checkout, scope.commit, targets)
    result["observation"] = observation
    return result
