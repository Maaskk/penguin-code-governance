"""Deterministic local assessment, verification and CPE snapshot commands."""

import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
from .cpe_snapshot import encoded, ingest, sha_file, strict_pairs
from .dependency_assessment import assess, verify
from .vulnerability_catalog import Catalog, require
from .snapshot_session import VerifiedDatabase


def read_json(path):
    path = Path(path)
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size <= 4 * 1024**2,
        "Input file budget",
    )
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=strict_pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Non-finite JSON")),
    )


def catalog_records(path, snapshot, selectors):
    with CatalogBatch(path, snapshot) as batch:
        result = batch.records(selectors)
    return result


def inventory_component(inventory, reference):
    from .dependency_inventory import validate_inventory

    validate_inventory(inventory)
    matches = [
        component
        for component in inventory["components"]
        if component["source_ref"] == reference
    ]
    require(len(matches) == 1, "Exact unique inventory component required")
    return matches[0]


def read_meta(path):
    path = Path(path)
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size <= 16384,
        "META file budget",
    )
    return path.read_bytes()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("assess", "verify"):
        command = commands.add_parser(name)
        command.add_argument("--input", required=True)
        command.add_argument("--catalog")
        if name == "assess":
            command.add_argument("--output", required=True)
        else:
            command.add_argument("--receipt", required=True)
    command = commands.add_parser("cpe-import")
    command.add_argument("--previous")
    command.add_argument("--profile")
    for name in (
        "dictionary",
        "dictionary-meta",
        "match",
        "match-meta",
        "catalog-snapshot",
        "output",
    ):
        command.add_argument("--" + name, required=True)
    command = commands.add_parser("live-cpe")
    command.add_argument("--profile")
    command.add_argument("--directory", required=True)
    command.add_argument("--output", required=True)
    command.add_argument("--catalog-snapshot", required=True)
    command.add_argument("--allow-full-download", action="store_true")
    command = commands.add_parser("cpe-probe")
    command.add_argument("--directory", required=True)
    command.add_argument("--profile")
    command = commands.add_parser("certfr-refresh")
    command.add_argument("--kind", choices=("avis", "alerte"), required=True)
    command.add_argument("--index", required=True)
    command.add_argument("--details-directory")
    command.add_argument("--previous")
    command.add_argument("--as-of", required=True)
    command.add_argument("--output", required=True)
    command.add_argument("--max-age-days", type=int, default=30)
    command.add_argument("--clock-skew-seconds", type=int, default=300)
    args = parser.parse_args(argv)
    try:
        if args.command == "certfr-refresh":
            from .certfr_refresh import refresh
            from . import certfr

            source = Path(args.index)
            require(
                source.is_file()
                and not source.is_symlink()
                and source.stat().st_size <= certfr.MAX_INDEX,
                "Index input budget",
            )
            details = {}
            if args.details_directory:
                paths = list(Path(args.details_directory).glob("*.json"))
                require(len(paths) <= 20, "Detail batch budget")
                for path in paths:
                    certfr.reference(path.stem, args.kind)
                    require(
                        path.is_file()
                        and not path.is_symlink()
                        and path.stat().st_size <= certfr.MAX_DETAIL,
                        "Detail input budget",
                    )
                    details[path.stem] = path.read_bytes()
            print(
                encoded(
                    refresh(
                        args.output,
                        args.kind,
                        source.read_bytes(),
                        details,
                        as_of=args.as_of,
                        previous=args.previous,
                        max_age_days=args.max_age_days,
                        clock_skew_seconds=args.clock_skew_seconds,
                    )
                )
            )
            return 0
        from .cpe_profile import ResourceProfile

        profile = (
            ResourceProfile(**read_json(args.profile)).validate()
            if getattr(args, "profile", None)
            else None
        )
        if args.command == "cpe-probe":
            from .cpe_acquisition import probe

            result = probe(args.directory, profile=profile)
            print(encoded(result))
            return 0 if result["status"] == "metadata_only" else 1
        if args.command == "live-cpe":
            from .cpe_acquisition import acquire

            feeds = acquire(
                args.directory,
                profile=profile,
                allow_archive_download=args.allow_full_download,
            )
            print(
                encoded(
                    ingest(args.output, feeds, args.catalog_snapshot, profile=profile)
                )
            )
            return 0
        if args.command == "cpe-import":
            result = ingest(
                args.output,
                {
                    "dictionary": (
                        Path(args.dictionary),
                        read_meta(args.dictionary_meta),
                    ),
                    "match": (Path(args.match), read_meta(args.match_meta)),
                },
                args.catalog_snapshot,
                previous=args.previous,
                profile=profile,
            )
            print(encoded(dict(manifest=result, database_sha256=sha_file(args.output))))
            return 0
        inputs = read_json(args.input)
        require(
            set(inputs)
            <= {
                "component",
                "inventory",
                "records",
                "scope",
                "snapshot",
                "target_cpe",
                "environment",
                "comparator",
                "selectors",
                "mapping",
                "inventory_context",
                "admitted_report",
                "as_of",
                "retained_osv",
            },
            "Unexpected input field",
        )
        inputs = prepare_inputs(inputs)
        if args.catalog:
            require(
                "records" not in inputs, "Choose catalog selectors or explicit records"
            )
            selectors = inputs.pop("selectors", [])
            with CatalogBatch(args.catalog, inputs["snapshot"]) as batch:
                inputs["records"] = batch.records(selectors)
                inputs["catalog_database_sha256"] = batch.sha256
        require("selectors" not in inputs, "Catalog required for selectors")
        if args.command == "verify":
            valid = verify(read_json(args.receipt), **inputs)
            print(encoded(dict(valid=valid)))
            return 0 if valid else 1
        result = assess(**inputs)
        output = Path(args.output)
        with output.open("x", encoding="utf-8") as stream:
            stream.write(encoded(result) + "\n")
        print(
            encoded(
                dict(output_sha256=sha_file(output), assessment_sha256=result["sha256"])
            )
        )
        return 0
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        print(
            encoded(
                dict(status="error", reason=type(error).__name__, message=str(error))
            )
        )
        return 2


class CatalogBatch:
    def __init__(self, path, snapshot, expected_sha256=None):
        self.session = VerifiedDatabase(path, expected_sha256=expected_sha256)
        self.snapshot = snapshot

    def __enter__(self):
        session = self.session.__enter__()
        try:
            row = session.db.execute("SELECT snapshot FROM metadata").fetchone()
            require(
                row is not None and row[0] == self.snapshot, "Catalog snapshot mismatch"
            )
            self.sha256 = session.sha256
            return self
        except BaseException:
            session.close()
            raise

    def __exit__(self, *args):
        return self.session.__exit__(*args)

    def records(self, selectors):
        require(
            isinstance(selectors, list) and len(selectors) <= 100, "Selector budget"
        )
        rows = []
        for selector in selectors:
            require(
                isinstance(selector, dict)
                and set(selector) == {"kind", "id", "source"}
                and selector["kind"] in ("osv", "advisories", "cve_records"),
                "Invalid catalog selector",
            )
            require(
                all(
                    isinstance(value, str) and 0 < len(value) <= 256
                    for value in selector.values()
                ),
                "Invalid selector identity",
            )
            row = self.session.db.execute(
                "SELECT body FROM entries WHERE kind=? AND id=? AND source=?",
                (selector["kind"], selector["id"], selector["source"]),
            ).fetchone()
            body = (
                json.loads(row[0])
                if row
                else dict(id=selector["id"], missing_from_snapshot=True)
            )
            require(isinstance(body, dict), "Malformed catalog projection")
            format_name = "unsupported"
            if selector["kind"] == "osv" and body.get("affected_retained") is True:
                body["affected"] = body.get("affected_packages")
                format_name = "osv"
            elif selector["source"].split(":", 1)[0].split("-", 1)[
                0
            ] == "nvd" and selector["kind"] in ("advisories", "cve_records"):
                format_name = "nvd"
            rows.append(
                dict(
                    source=selector["source"],
                    id=selector["id"],
                    kind=selector["kind"],
                    format=format_name,
                    record=body,
                    provenance=dict(
                        catalog_snapshot=self.snapshot, physical_sha256=self.sha256
                    ),
                )
            )
        return rows


def prepare_inputs(request):
    require(isinstance(request, dict), "Invalid request")
    inputs = dict(request)
    if "retained_osv" in inputs:
        from .osv_retained import assessment_row

        require(
            "records" not in inputs and "selectors" not in inputs,
            "Choose retained sources or catalog/raw records",
        )
        envelopes = inputs.pop("retained_osv")
        require(
            isinstance(envelopes, list) and 0 < len(envelopes) <= 100,
            "Retained OSV batch budget",
        )
        inputs["records"] = [assessment_row(envelope) for envelope in envelopes]
    if "admitted_report" in inputs:
        report = inputs.pop("admitted_report")
        require(
            "inventory" not in inputs
            and "component" not in inputs
            and "inventory_context" not in inputs,
            "Choose admitted report or standalone fixture",
        )
        require(
            isinstance(report, dict)
            and {"repo", "commit", "dependency_inventory"} <= set(report),
            "Invalid admitted report",
        )
        inputs["inventory"] = report["dependency_inventory"]
        inputs["inventory_context"] = {
            "repository": report["repo"],
            "revision": report["commit"],
        }
        inputs["admitted_report_sha256"] = hashlib.sha256(
            encoded(report).encode()
        ).hexdigest()
    if "inventory" in inputs:
        require("component" not in inputs, "Choose component or inventory")
        inventory = inputs.pop("inventory")
        context = inputs.pop("inventory_context", None)
        scope = inputs["scope"]
        require(
            isinstance(context, dict)
            and context
            == {"repository": scope["repository"], "revision": scope["revision"]},
            "Inventory admission context mismatch",
        )
        require(
            hashlib.sha256(encoded(inventory).encode()).hexdigest()
            == scope["inventory_sha256"],
            "Inventory digest mismatch",
        )
        inputs["component"] = inventory_component(inventory, scope["component_ref"])
    require("inventory_context" not in inputs, "Unexpected admission context")
    return inputs


if __name__ == "__main__":
    raise SystemExit(main())
