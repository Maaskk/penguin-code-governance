"""Standalone bounded retained-byte OSV adapter. Does not migrate shared catalogs."""

import base64
import hashlib
import json

from .cpe_snapshot import encoded, strict_pairs
from .dependency_assessment import strict_timestamp
from .vulnerability_catalog import require

MAX_RAW_BYTES = 1024 * 1024
MAX_ENVELOPE_BYTES = 4 * 1024 * 1024
SCHEMA = "appsec.osv-retained.v1"


def retain(raw, *, source, record_id, captured_at=None):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_RAW_BYTES, "OSV raw byte budget")
    require(
        all(isinstance(v, str) and 0 < len(v) <= 256 for v in (source, record_id)),
        "OSV source identity",
    )
    if captured_at is not None:
        strict_timestamp(captured_at)
    try:
        record = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=strict_pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError("Non-finite JSON")
            ),
        )
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid bounded OSV JSON") from exc
    require(
        isinstance(record, dict) and record.get("id") == record_id,
        "OSV record identity",
    )
    require(
        isinstance(record.get("affected"), list)
        and 0 < len(record["affected"]) <= 1000,
        "OSV raw affected absent or truncated",
    )
    envelope = dict(
        schema=SCHEMA,
        source=source,
        id=record_id,
        format="osv",
        captured_at=captured_at,
        completeness="exact_retained_record",
        raw_sha256=hashlib.sha256(raw).hexdigest(),
        raw_base64=base64.b64encode(raw).decode("ascii"),
        projection=record,
        limitations=[
            "source_identity_is_local_assertion",
            "not_comprehensive_advisory_coverage",
            "retention_not_semantic_validity",
        ],
    )
    require(
        len(encoded(envelope).encode()) <= MAX_ENVELOPE_BYTES, "OSV envelope budget"
    )
    return envelope


def validate(envelope):
    require(
        isinstance(envelope, dict)
        and len(encoded(envelope).encode()) <= MAX_ENVELOPE_BYTES,
        "OSV envelope budget",
    )
    text = envelope.get("raw_base64")
    require(
        isinstance(text, str) and 0 < len(text) <= 4 * ((MAX_RAW_BYTES + 2) // 3),
        "OSV retained byte budget",
    )
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid retained OSV encoding") from exc
    expected = retain(
        raw,
        source=envelope.get("source"),
        record_id=envelope.get("id"),
        captured_at=envelope.get("captured_at"),
    )
    require(expected == envelope, "OSV retained projection/content mismatch")
    return expected


def assessment_row(envelope):
    """Recompute from original bytes. Never trusts an old affected_retained marker."""
    value = validate(envelope)
    return dict(
        source=value["source"],
        id=value["id"],
        format="osv",
        kind="retained_osv",
        record=value["projection"],
        provenance=dict(
            retained_schema=SCHEMA,
            raw_sha256=value["raw_sha256"],
            envelope_sha256=hashlib.sha256(encoded(value).encode()).hexdigest(),
            captured_at=value["captured_at"],
            content_verification="recomputed_from_retained_bytes",
            source_authentication="not_established",
        ),
    )
