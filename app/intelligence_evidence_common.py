"""Bounded local evidence utilities. No network, service integration or raw summaries."""

import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from .cpe_snapshot import encoded, strict_pairs
from .dependency_assessment import verify as verify_r3, POLICY as R3_POLICY

MAX_INPUT_BYTES = 8 * 1024**2
MAX_OUTPUT_BYTES = 1024**2
INPUT_KEYS = {
    "component",
    "records",
    "scope",
    "snapshot",
    "target_cpe",
    "environment",
    "comparator",
    "mapping",
    "catalog_database_sha256",
    "admitted_report_sha256",
    "as_of",
}


def require(condition, code):
    if not condition:
        raise ValueError(code)


def bounded(value, maximum=MAX_INPUT_BYTES):
    try:
        raw = encoded(value).encode("utf-8")
    except (ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid_evidence_json") from exc
    require(len(raw) <= maximum, "evidence_byte_budget")
    return raw


def snapshot(value, maximum=MAX_INPUT_BYTES):
    """Capture bounded JSON values before verification; do not share caller-owned structures."""
    return json.loads(bounded(value, maximum))


def digest(value):
    return hashlib.sha256(bounded(value)).hexdigest()


def seal(value):
    bounded(value, MAX_OUTPUT_BYTES)
    return {"sha256": digest(value), "evidence": value}


def validated_assessment(inputs, receipt):
    bounded(inputs)
    bounded(receipt, 4 * 1024**2)
    require(
        isinstance(inputs, dict)
        and {"component", "records", "scope", "snapshot"} <= set(inputs) <= INPUT_KEYS,
        "prepared_r3_inputs_required",
    )
    require(
        isinstance(receipt, dict) and set(receipt) == {"sha256", "assessment"},
        "r3_receipt_required",
    )
    try:
        valid = verify_r3(receipt, **inputs)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise ValueError("invalid_r3_evidence") from exc
    require(valid, "r3_evidence_mismatch")
    require(receipt["assessment"]["policy"] == R3_POLICY, "stale_r3_policy")
    return receipt["assessment"]


def binding(inputs, assessment):
    scope = inputs["scope"]
    return {
        "scope_sha256": digest(scope),
        "component_sha256": digest(inputs["component"]),
        "component_ref_sha256": digest(scope["component_ref"]),
        "repository_sha256": digest(scope["repository"]),
        "revision_sha256": digest(scope["revision"]),
        "inventory_sha256": scope["inventory_sha256"],
        "logical_catalog_sha256": assessment["catalog_snapshot"],
        "physical_catalog_sha256": assessment["catalog_database_sha256"],
        "admitted_report_sha256": assessment["admitted_report_sha256"],
        "as_of": assessment["as_of"],
        "assessment_input_sha256": assessment["input_sha256"],
    }


def read_local_bytes(path, maximum):
    path = Path(path)
    entry = path.lstat()
    require(
        stat.S_ISREG(entry.st_mode) and 0 < entry.st_size <= maximum,
        "input_file_budget",
    )
    fd = os.open(
        path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        opened = os.fstat(fd)
        require(
            stat.S_ISREG(opened.st_mode)
            and (opened.st_dev, opened.st_ino) == (entry.st_dev, entry.st_ino)
            and opened.st_size <= maximum,
            "input_file_changed",
        )
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(maximum + 1)
        require(0 < len(raw) <= maximum, "input_file_budget")
        return raw
    finally:
        if fd is not None:
            os.close(fd)


def load_json(path):
    try:
        return json.loads(
            read_local_bytes(path, MAX_INPUT_BYTES).decode("utf-8"),
            object_pairs_hook=strict_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(
                ValueError("nonfinite_json")
            ),
        )
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid_input_json") from exc


def publish_new(path, value):
    """Stage only new evidence; exclusive atomic link, no overwrite of accepted bytes."""
    raw = bounded(value, MAX_OUTPUT_BYTES) + b"\n"
    path = Path(path).absolute()
    parent = path.parent
    require(parent.is_dir() and not parent.is_symlink(), "evidence_parent_required")
    if os.name == "posix":
        require(
            stat.S_IMODE(parent.stat().st_mode) & 0o077 == 0, "private_parent_required"
        )
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=parent, prefix=".evidence-", delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(
            temporary, path
        )  # atomic exclusive publication; fails if any leaf already exists
    finally:
        if temporary is not None:
            temporary.unlink()
