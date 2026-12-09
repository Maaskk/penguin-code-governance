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
    require(isinstance(selectors, list) and len(selectors) <= 100, "Selector budget")
    catalog = Catalog(Path(path))
    require(catalog.sources()["snapshot"] == snapshot, "Catalog snapshot mismatch")
    rows = []
    with closing(catalog.connect()) as db:
        for selector in selectors:
            require(
                set(selector) == {"kind", "id", "source"}
                and selector["kind"] in ("osv", "advisories", "cve_records"),
                "Invalid source selector",
            )
            found = db.execute(
                "SELECT body FROM entries WHERE kind=? AND id=? AND source=?",
                (selector["kind"], selector["id"], selector["source"]),
            ).fetchone()
            if found is None:
                rows.append(
                    dict(
                        source="osv" if selector["kind"] == "osv" else "nvd",
                        id=selector["id"],
                        record=dict(id=selector["id"], missing_from_snapshot=True),
                    )
                )
                continue
            body = json.loads(found[0])
            if selector["kind"] == "osv":
                # Existing projection retains the original affected package array.
                body["affected"] = (
                    body.get("affected_packages")
                    if body.get("affected_retained") is True
                    else None
                )
            rows.append(
                dict(
                    source="osv" if selector["kind"] == "osv" else "nvd",
                    id=selector["id"],
                    record=body,
                )
            )
    return rows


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
    command.add_argument("--directory", required=True)
    command.add_argument("--output", required=True)
    command.add_argument("--catalog-snapshot", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "live-cpe":
            from .cpe_acquisition import acquire

            feeds = acquire(args.directory)
            print(encoded(ingest(args.output, feeds, args.catalog_snapshot)))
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
            },
            "Unexpected input field",
        )
        if "inventory" in inputs:
            require("component" not in inputs, "Choose inventory or authored component")
            inventory = inputs.pop("inventory")
            require(
                hashlib.sha256(encoded(inventory).encode()).hexdigest()
                == inputs["scope"]["inventory_sha256"],
                "Inventory digest mismatch",
            )
            inputs["component"] = inventory_component(
                inventory, inputs["scope"]["component_ref"]
            )
        if args.catalog:
            require(
                "records" not in inputs,
                "Choose catalog selectors or explicit fixture records",
            )
            inputs["records"] = catalog_records(
                args.catalog, inputs["snapshot"], inputs.pop("selectors", [])
            )
            inputs["catalog_database_sha256"] = sha_file(args.catalog)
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


if __name__ == "__main__":
    raise SystemExit(main())
