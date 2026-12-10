"""Bounded immutable CERT-FR enrichment using the existing source parser."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from . import certfr
from .cpe_snapshot import encoded, strict_pairs
from .vulnerability_catalog import require

MAX_DETAIL_BATCH = 20


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def parse_time(value):
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(timestamp.tzinfo is not None, "Explicit timezone required")
    return timestamp


def freshness(modified, as_of, max_age_days, clock_skew_seconds):
    if not modified:
        return "unknown"
    try:
        timestamp = parse_time(modified)
    except (ValueError, AttributeError):
        return "unknown_timezone_or_date"
    age = (as_of - timestamp).total_seconds()
    if age < -clock_skew_seconds:
        return "future_timestamp"
    return "stale" if age > max_age_days * 86400 else "within_policy_age"


def read_verified(path, expected, maximum):
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size <= maximum,
        "Invalid cached source file",
    )
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    require(
        (before.st_ino, before.st_size, before.st_mtime_ns)
        == (after.st_ino, after.st_size, after.st_mtime_ns)
        and digest(raw) == expected,
        "Cached source digest mismatch",
    )
    return raw


def previous_rows(directory, kind):
    if directory is None:
        return {}, None
    directory = Path(directory)
    manifest_path = directory / "manifest.json"
    require(
        manifest_path.is_file()
        and not manifest_path.is_symlink()
        and manifest_path.stat().st_size <= 1024**2,
        "Invalid prior manifest",
    )
    manifest = json.loads(manifest_path.read_text(), object_pairs_hook=strict_pairs)
    canonical_manifest = dict(manifest)
    expected = canonical_manifest.pop("snapshot", None)
    require(
        digest(encoded(canonical_manifest).encode()) == expected,
        "Prior manifest digest mismatch",
    )
    require(
        manifest["schema"] == "appsec.certfr-refresh.v1"
        and manifest["kind"] == kind
        and manifest["complete"] is True,
        "Incompatible prior source snapshot",
    )
    raw = read_verified(
        directory / "records.jsonl", manifest["records_sha256"], 64 * 1024**2
    )
    rows = [
        json.loads(line, object_pairs_hook=strict_pairs) for line in raw.splitlines()
    ]
    require(
        len(rows) == manifest["record_count"]
        and len({row["id"] for row in rows}) == len(rows),
        "Prior source count mismatch",
    )
    return {row["id"]: row for row in rows}, manifest


def refresh(
    output,
    kind,
    index_raw,
    details,
    *,
    as_of,
    previous=None,
    max_age_days=30,
    clock_skew_seconds=300
):
    require(
        kind in certfr.TYPES and isinstance(index_raw, bytes),
        "Unsupported CERT-FR source",
    )
    require(
        type(max_age_days) is int
        and 1 <= max_age_days <= 3650
        and type(clock_skew_seconds) is int
        and 0 <= clock_skew_seconds <= 86400,
        "Invalid freshness policy",
    )
    clock = parse_time(as_of)
    require(
        isinstance(details, dict) and len(details) <= MAX_DETAIL_BATCH,
        "Detail batch budget",
    )
    current = certfr.index(index_raw, kind)
    require(set(details) <= set(current), "Detail ID not present in supplied index")
    old, old_manifest = previous_rows(previous, kind)
    if old:
        require(len(current) >= len(old) * 0.8, "Unexpected CERT-FR index shrink")
        require(
            clock >= parse_time(old_manifest["as_of"]), "Source capture clock regressed"
        )
    output = Path(output)
    require(
        not output.exists() and not output.is_symlink(),
        "New snapshot directory required",
    )
    output.mkdir(parents=True, mode=0o700)
    raw_directory = output / "raw"
    raw_directory.mkdir(mode=0o700)
    (output / "index.json").write_bytes(index_raw)
    projected = []
    counts = dict(index_only=0, captured=0, reused=0, invalid=0)
    for ident, row in sorted(current.items()):
        row = dict(row, source="certfr", source_index_sha256=digest(index_raw))
        raw = details.get(ident)
        prior = old.get(ident)
        reused = False
        if (
            raw is None
            and prior
            and prior.get("detail_status") == "captured"
            and prior.get("modified") == row.get("modified")
        ):
            raw = read_verified(
                Path(previous) / "raw" / (ident + ".json"),
                prior["detail_sha256"],
                certfr.MAX_DETAIL,
            )
            reused = True
        if raw is not None:
            require(
                isinstance(raw, bytes) and 0 < len(raw) <= certfr.MAX_DETAIL,
                "Detail record byte budget",
            )
            try:
                parsed = json.loads(raw, object_pairs_hook=strict_pairs)
                require(isinstance(parsed, dict), "Invalid detail object")
                row = certfr.detail(raw, row)
                (raw_directory / (ident + ".json")).write_bytes(raw)
                counts["reused" if reused else "captured"] += 1
            except (ValueError, TypeError, KeyError, AttributeError):
                row = dict(
                    row, detail_status="invalid", detail_input_sha256=digest(raw)
                )
                counts["invalid"] += 1
        else:
            counts["index_only"] += 1
        row["freshness"] = freshness(
            row.get("modified"), clock, max_age_days, clock_skew_seconds
        )
        row["applicability"] = "not_assessed"
        projected.append(row)
    records = b"".join((encoded(row) + "\n").encode() for row in projected)
    (output / "records.jsonl").write_bytes(records)
    removed = sorted(set(old) - set(current))
    manifest = dict(
        schema="appsec.certfr-refresh.v1",
        kind=kind,
        as_of=as_of,
        source_url=certfr.HOST + "/" + kind + "/json/",
        source_index_sha256=digest(index_raw),
        record_count=len(projected),
        records_sha256=digest(records),
        counts=counts,
        removed_from_index=removed,
        removal_is_not_local_remediation=True,
        source_terms="official_source_terms_not_declared_in_payload",
        policy=dict(
            max_age_days=max_age_days,
            clock_skew_seconds=clock_skew_seconds,
            naive_dates="unknown_timezone",
            shrink_fraction_limit=0.2,
        ),
        complete=True,
        detail_coverage_complete=counts["captured"] + counts["reused"]
        == len(projected),
    )
    manifest["snapshot"] = digest(encoded(manifest).encode())
    # The manifest is written last. A directory without it is never an accepted snapshot.
    with (output / "manifest.json").open("x", encoding="utf-8") as stream:
        stream.write(encoded(manifest) + "\n")
    return manifest
