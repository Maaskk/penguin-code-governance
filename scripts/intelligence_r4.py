"""Standalone offline companion/agent/feed evidence CLI and authored example."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.dependency_assessment import assess
from app.intelligence_evidence_common import (
    load_json,
    read_local_bytes,
    publish_new,
    require,
)
from app.intelligence_coverage import build_coverage, verify_coverage
from app.intelligence_tool_evidence import build_tool_evidence, verify_tool_evidence
from app.intelligence_feed_preflight import preflight, verify_preflight, MAX_COMPRESSED


def authored_inputs(index=0, conflict=False):
    ident = "x_AUTHORED-R4"
    first = dict(
        source="fixture:first",
        format="osv",
        id=ident,
        record=dict(
            id=ident,
            affected=[
                dict(
                    package=dict(ecosystem="npm", name="example"),
                    ranges=[
                        dict(
                            type="SEMVER",
                            events=[dict(introduced="0"), dict(fixed="2.0.0")],
                        )
                    ],
                )
            ],
        ),
    )
    if conflict:
        second = dict(
            source="fixture:second",
            format="osv",
            id=ident,
            record=dict(
                id=ident,
                affected=[
                    dict(
                        package=dict(ecosystem="npm", name="example"),
                        ranges=[
                            dict(
                                type="SEMVER",
                                events=[dict(introduced="0"), dict(fixed="1.0.0")],
                            )
                        ],
                    )
                ],
            ),
        )
    else:
        second = dict(
            source="fixture:missing",
            id="x_MISSING",
            record=dict(id="x_MISSING", missing_from_snapshot=True),
        )
    reference = f"authored/component/{index}"
    return dict(
        component=dict(
            purl="pkg:npm/example@1.2.0", version="1.2.0", source_ref=reference
        ),
        records=[first, second],
        scope=dict(
            repository="authored/r4-evidence",
            revision="a" * 40,
            inventory_sha256="b" * 64,
            component_ref=reference,
        ),
        snapshot="c" * 64,
        catalog_database_sha256="d" * 64,
        as_of="2026-12-10T00:00:00Z",
    )


def authored_feed():
    members = []
    payloads = []
    buffer = io.BytesIO()
    for index in range(2):
        h = dict(version="2.0", startIndex=index, resultsPerPage=1, totalResults=2)
        raw = json.dumps(
            dict(h, products=[dict(authored=index)]), sort_keys=True
        ).encode()
        payloads.append(raw)
        members.append(
            dict(
                name=f"chunk-{index}.json",
                index=index,
                bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                header=h,
            )
        )
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for row, raw in zip(members, payloads):
            info = tarfile.TarInfo(row["name"])
            info.size = len(raw)
            archive.addfile(info, io.BytesIO(raw))
    expanded = buffer.getvalue()
    compressed = gzip.compress(expanded, mtime=0)
    aggregate = b"".join(payloads)
    manifest = dict(
        schema="appsec.feed-manifest.v1",
        source_mode="authored_fixture",
        source_id="fixture.cpe_dictionary",
        complete=True,
        compressed=dict(
            bytes=len(compressed), sha256=hashlib.sha256(compressed).hexdigest()
        ),
        expanded_tar=dict(
            bytes=len(expanded), sha256=hashlib.sha256(expanded).hexdigest()
        ),
        members=members,
        aggregate=dict(
            domain="ordered_members",
            bytes=len(aggregate),
            sha256=hashlib.sha256(aggregate).hexdigest(),
        ),
    )
    return manifest, compressed


def example(output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    for conflict in (False, True):
        folder = output / ("conflict" if conflict else "missing")
        folder.mkdir(mode=0o700)
        inputs = authored_inputs(conflict=conflict)
        receipt = assess(**inputs)
        coverage = build_coverage(inputs, receipt)
        publish_new(folder / "input.json", inputs)
        publish_new(folder / "assessment.json", receipt)
        publish_new(folder / "coverage.json", coverage)
        for role in ("A3", "A4"):
            tool = build_tool_evidence(inputs, receipt, coverage, role=role)
            require(
                verify_tool_evidence(tool, inputs, receipt, coverage, role=role),
                "example_verification_failed",
            )
            publish_new(folder / (role + ".json"), tool)
    manifest, archive = authored_feed()
    feed = preflight(manifest, archive)
    require(
        verify_preflight(feed, manifest, archive), "feed_example_verification_failed"
    )
    publish_new(output / "manifest.json", manifest)
    publish_new(output / "feed-evidence.json", feed)
    # No archive or private record is published with the example.
    publish_new(
        output / "example.json",
        dict(
            mode="authored_offline_fixture",
            examples=["missing", "conflict"],
            catalog_identity="authored_declared_identifiers_no_database_used",
            agent_execution=False,
            human_review_required=True,
            official_source_accepted=False,
            archive_downloads=0,
        ),
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("coverage", "verify-coverage", "tool", "verify-tool"):
        p = sub.add_parser(name)
        p.add_argument("--input", required=True)
        p.add_argument("--assessment", required=True)
        if "tool" in name:
            p.add_argument("--coverage", required=True)
            p.add_argument("--role", choices=("A3", "A4"), required=True)
        if name.startswith("verify"):
            p.add_argument("--evidence", required=True)
        else:
            p.add_argument("--output", required=True)
    for name in ("feed", "verify-feed"):
        p = sub.add_parser(name)
        p.add_argument("--manifest", required=True)
        p.add_argument("--archive")
        p.add_argument(
            "--evidence" if name.startswith("verify") else "--output", required=True
        )
    p = sub.add_parser("example")
    p.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "example":
            example(args.output)
            print(json.dumps(dict(status="authored_example_written")))
            return 0
        if "feed" in args.command:
            manifest = load_json(args.manifest)
            archive = (
                read_local_bytes(args.archive, MAX_COMPRESSED) if args.archive else None
            )
            if args.command == "verify-feed":
                valid = verify_preflight(load_json(args.evidence), manifest, archive)
            else:
                result = preflight(manifest, archive)
        else:
            inputs, receipt = load_json(args.input), load_json(args.assessment)
            if "tool" in args.command:
                coverage = load_json(args.coverage)
                if args.command == "verify-tool":
                    valid = verify_tool_evidence(
                        load_json(args.evidence),
                        inputs,
                        receipt,
                        coverage,
                        role=args.role,
                    )
                else:
                    result = build_tool_evidence(
                        inputs, receipt, coverage, role=args.role
                    )
            elif args.command == "verify-coverage":
                valid = verify_coverage(load_json(args.evidence), inputs, receipt)
            else:
                result = build_coverage(inputs, receipt)
        if args.command.startswith("verify"):
            print(json.dumps(dict(valid=valid)))
            return 0 if valid else 1
        publish_new(args.output, result)
        print(json.dumps(dict(status="written", sha256=result["sha256"])))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        # Fixed error code: exceptions must not leak arbitrary local paths or source text.
        print(
            json.dumps(
                dict(status="error", code="invalid_or_unpublishable_local_evidence")
            )
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
