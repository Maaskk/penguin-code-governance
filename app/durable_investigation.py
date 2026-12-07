"""Resume actual artifact-bound local investigations, one read-only step at a time."""
import hashlib
from pathlib import Path

from .config_investigation import finalize_binding, plan_binding
from .scanner_investigation import plan_observation
from .investigation_checkpoint import advance


def _context(kind, metadata):
    names = ("durable_investigation.py", "config_investigation.py",
             "scanner_investigation.py", "review.py", "sarif_levels.py")
    return {"kind": kind, "metadata": metadata,
            "policy": {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                       for name in names}}


def advance_observation(database, run_id, repository_id, checkout, scope, artifact,
                        source_ref, location_index):
    targets, observation = plan_observation(scope, artifact, source_ref, location_index)
    result = advance(database, run_id, repository_id, checkout, scope.commit, targets,
                     context=_context("scanner", observation))
    result["observation"] = observation
    return result


def advance_binding(database, run_id, repository_id, checkout, scope, artifact, row_index):
    targets, binding = plan_binding(scope, artifact, row_index)
    result = advance(database, run_id, repository_id, checkout, scope.commit, targets,
                     context=_context("configuration", binding))
    return finalize_binding(result, binding)
