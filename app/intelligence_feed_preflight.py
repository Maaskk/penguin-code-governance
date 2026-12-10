"""Offline bounded manifest/fixture checks. Official archive acceptance is never inferred."""

import gzip
import hashlib
import io
import json
from pathlib import PurePosixPath
import re
import tarfile
from .cpe_snapshot import strict_pairs
from .intelligence_evidence_common import bounded, digest, require, seal, snapshot

MAX_COMPRESSED = 1024**2
MAX_EXPANDED = 4 * 1024**2
MAX_MEMBER = 1024**2
MAX_MEMBERS = 64
SCHEMA = "appsec.feed-preflight.v1"
POLICY = "offline-authored-feed-preflight-v1"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def integer(value, maximum):
    require(type(value) is int and 0 < value <= maximum, "invalid_feed_size")
    return value


def hex_digest(value):
    require(
        isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value),
        "invalid_feed_digest",
    )


def safe_name(value):
    require(
        isinstance(value, str)
        and 0 < len(value) <= 160
        and re.fullmatch(r"[A-Za-z0-9_./-]+\.json", value) is not None,
        "invalid_member_name",
    )
    path = PurePosixPath(value)
    require(
        not path.is_absolute()
        and ".." not in path.parts
        and str(path) == value
        and ":" not in value,
        "unsafe_member_name",
    )
    return value


def header(value):
    require(
        isinstance(value, dict)
        and set(value) == {"version", "startIndex", "resultsPerPage", "totalResults"},
        "invalid_chunk_header",
    )
    require(
        value["version"] == "2.0"
        and type(value["startIndex"]) is int
        and 0 <= value["startIndex"] <= 1000000,
        "invalid_chunk_header",
    )
    integer(value["resultsPerPage"], 1000)
    integer(value["totalResults"], 1000000)
    return value


def validate_manifest(manifest):
    bounded(manifest, 128 * 1024)
    require(
        isinstance(manifest, dict)
        and set(manifest)
        == {
            "schema",
            "source_mode",
            "source_id",
            "complete",
            "compressed",
            "expanded_tar",
            "members",
            "aggregate",
        },
        "invalid_manifest_shape",
    )
    require(manifest["schema"] == "appsec.feed-manifest.v1", "unknown_manifest_version")
    mode = manifest["source_mode"]
    source = manifest["source_id"]
    require(
        mode in ("authored_fixture", "official_feed")
        and source
        in (
            "fixture.cpe_dictionary",
            "fixture.cpe_match",
            "nvd.cpe_dictionary",
            "nvd.cpe_match",
        )
        and (source.startswith("fixture.") == (mode == "authored_fixture")),
        "invalid_source_identity",
    )
    require(type(manifest["complete"]) is bool, "invalid_complete_state")
    for field, maximum in (
        ("compressed", MAX_COMPRESSED),
        ("expanded_tar", MAX_EXPANDED),
    ):
        value = manifest[field]
        require(
            isinstance(value, dict) and set(value) == {"bytes", "sha256"},
            "invalid_feed_metadata",
        )
        integer(value["bytes"], maximum)
        hex_digest(value["sha256"])
    members = manifest["members"]
    require(
        isinstance(members, list) and 0 < len(members) <= MAX_MEMBERS, "member_budget"
    )
    seen = set()
    offset = 0
    expected_total = None
    all_headers = True
    for index, member in enumerate(members):
        require(
            isinstance(member, dict)
            and set(member) == {"name", "index", "bytes", "sha256", "header"},
            "invalid_member_metadata",
        )
        name = safe_name(member["name"])
        require(
            name not in seen
            and type(member["index"]) is int
            and member["index"] == index,
            "duplicate_or_reordered_member",
        )
        seen.add(name)
        integer(member["bytes"], MAX_MEMBER)
        hex_digest(member["sha256"])
        if member["header"] is None:
            all_headers = False
            continue
        h = header(member["header"])
        # After an absent header, no inferred offset can certify following chunks.
        if all_headers:
            require(h["startIndex"] == offset, "chunk_gap_or_overlap")
        offset = h["startIndex"] + h["resultsPerPage"]
        if expected_total is None:
            expected_total = h["totalResults"]
        require(
            h["totalResults"] == expected_total and offset <= expected_total,
            "inconsistent_chunk_total",
        )
    if manifest["complete"] and all_headers:
        require(offset == expected_total, "incomplete_chunk_sequence")
    member_bytes = sum(row["bytes"] for row in members)
    require(
        member_bytes <= manifest["expanded_tar"]["bytes"], "members_exceed_tar_size"
    )
    aggregate = manifest["aggregate"]
    require(
        isinstance(aggregate, dict) and set(aggregate) == {"domain", "bytes", "sha256"},
        "invalid_aggregate_metadata",
    )
    require(
        aggregate["domain"] in ("expanded_tar", "ordered_members", "unknown"),
        "unsupported_hash_domain",
    )
    if aggregate["domain"] == "unknown":
        require(
            aggregate["bytes"] is None and aggregate["sha256"] is None,
            "unknown_domain_has_no_claim",
        )
    else:
        integer(aggregate["bytes"], MAX_EXPANDED)
        hex_digest(aggregate["sha256"])
        if aggregate["domain"] == "expanded_tar":
            require(
                {k: aggregate[k] for k in ("bytes", "sha256")}
                == manifest["expanded_tar"],
                "inconsistent_expanded_domain",
            )
        else:
            require(
                aggregate["bytes"] == member_bytes, "inconsistent_member_aggregate_size"
            )
    return manifest


def observed_members(expanded, key):
    result = []
    try:
        with tarfile.open(fileobj=io.BytesIO(expanded), mode="r|") as archive:
            names = set()
            for member in archive:
                name = safe_name(member.name)
                require(
                    member.isfile() and not member.pax_headers,
                    "unsupported_archive_member",
                )
                require(
                    name not in names and len(names) < MAX_MEMBERS,
                    "duplicate_archive_member",
                )
                names.add(name)
                integer(member.size, MAX_MEMBER)
                stream = archive.extractfile(member)
                with stream:
                    raw = stream.read(MAX_MEMBER + 1)
                require(len(raw) == member.size, "truncated_archive_member")
                value = json.loads(
                    raw.decode("utf-8"),
                    object_pairs_hook=strict_pairs,
                    parse_constant=lambda _: (_ for _ in ()).throw(
                        ValueError("nonfinite_json")
                    ),
                )
                require(
                    isinstance(value, dict)
                    and isinstance(value.get(key), list)
                    and len(value[key]) <= 1000,
                    "invalid_member_document",
                )
                h = {
                    name: value[name]
                    for name in (
                        "version",
                        "startIndex",
                        "resultsPerPage",
                        "totalResults",
                    )
                    if name in value
                }
                if len(h) != 4:
                    h = None
                else:
                    header(h)
                    require(
                        len(value[key]) == h["resultsPerPage"],
                        "member_header_count_mismatch",
                    )
                result.append((name, raw, h))
            padding = 0
            while chunk := archive.fileobj.read(65536):
                require(not any(chunk), "trailing_archive_bytes")
                padding += len(chunk)
            require(padding >= 512, "incomplete_archive_end")
    except (tarfile.TarError, UnicodeError, RecursionError, EOFError) as exc:
        raise ValueError("invalid_bounded_archive") from exc
    return result


def preflight(manifest, archive_bytes=None):
    manifest = validate_manifest(snapshot(manifest, 128 * 1024))
    reasons = set()
    if not manifest["complete"]:
        reasons.add("manifest_incomplete")
    if manifest["source_mode"] == "official_feed":
        reasons.add("official_checksum_and_headers_not_independently_established")
    if manifest["aggregate"]["domain"] == "unknown":
        reasons.add("aggregate_domain_unknown")
    if any(row["header"] is None for row in manifest["members"]):
        reasons.add("manifest_headers_absent")
    checked = False
    if archive_bytes is None:
        reasons.add("archive_not_checked")
    else:
        require(
            type(archive_bytes) is bytes and 0 < len(archive_bytes) <= MAX_COMPRESSED,
            "compressed_budget",
        )
        require(
            manifest["compressed"]
            == dict(bytes=len(archive_bytes), sha256=sha(archive_bytes)),
            "compressed_metadata_mismatch",
        )
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(archive_bytes)) as stream:
                expanded = stream.read(MAX_EXPANDED + 1)
        except (OSError, EOFError) as exc:
            raise ValueError("invalid_gzip_fixture") from exc
        require(len(expanded) <= MAX_EXPANDED, "expanded_budget")
        require(
            manifest["expanded_tar"] == dict(bytes=len(expanded), sha256=sha(expanded)),
            "expanded_metadata_mismatch",
        )
        key = (
            "products"
            if manifest["source_id"].endswith("cpe_dictionary")
            else "matchStrings"
        )
        observed = observed_members(expanded, key)
        require(len(observed) == len(manifest["members"]), "missing_or_extra_member")
        offset = 0
        total = None
        for expected, (name, raw, h) in zip(manifest["members"], observed):
            require(
                name == expected["name"]
                and len(raw) == expected["bytes"]
                and sha(raw) == expected["sha256"],
                "member_metadata_mismatch",
            )
            if h is None:
                reasons.add("observed_headers_absent")
            else:
                require(
                    h["startIndex"] == offset
                    and (total is None or h["totalResults"] == total),
                    "observed_chunk_gap_or_overlap",
                )
                total = h["totalResults"]
                offset += h["resultsPerPage"]
                if expected["header"] is not None:
                    require(h == expected["header"], "observed_header_mismatch")
        if manifest["complete"] and total is not None:
            require(offset == total, "observed_sequence_incomplete")
        aggregate = manifest["aggregate"]
        if aggregate["domain"] != "unknown":
            data = (
                expanded
                if aggregate["domain"] == "expanded_tar"
                else b"".join(raw for _, raw, _ in observed)
            )
            require(
                aggregate
                == dict(domain=aggregate["domain"], bytes=len(data), sha256=sha(data)),
                "aggregate_domain_mismatch",
            )
        checked = True
    evidence = dict(
        schema=SCHEMA,
        policy=POLICY,
        manifest_sha256=digest(manifest),
        source_id_sha256=digest(manifest["source_id"]),
        source_mode=manifest["source_mode"],
        status="blocked" if reasons else "authored_fixture_verified",
        blocking_reasons=sorted(reasons),
        archive_checked=checked,
        official_source_accepted=False,
        archive_downloads=0,
        aggregate_domain=manifest["aggregate"]["domain"],
        compressed=manifest["compressed"],
        expanded_tar=manifest["expanded_tar"],
        members=[
            dict(
                name_sha256=digest(row["name"]),
                index=row["index"],
                bytes=row["bytes"],
                sha256=row["sha256"],
                header_sha256=digest(row["header"]),
            )
            for row in manifest["members"]
        ],
        limitations=[
            "authored_fixture_not_official_acceptance",
            "metadata_identity_is_local_assertion",
            "preflight_not_cpe_record_semantics",
            "no_extraction_or_network",
        ],
    )
    return seal(evidence)


def verify_preflight(receipt, manifest, archive_bytes=None):
    try:
        return receipt == preflight(manifest, archive_bytes)
    except (ValueError, TypeError, KeyError, AttributeError):
        return False
