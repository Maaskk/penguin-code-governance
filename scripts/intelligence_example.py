"""Reproduce a strictly authored inventory -> v2 assessment -> verification example."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from app.cpe_snapshot import encoded
from app.dependency_inventory import project
from app.intelligence_cli import main as cli
from test_dependency_inventory import fixture_payloads


def run(output):
    output.mkdir(parents=True, exist_ok=False)
    inventory = project(fixture_payloads())
    original = copy.deepcopy(inventory)
    advisory = dict(
        id="x_AUTHORED-1",
        affected=[
            dict(
                package=dict(ecosystem="PyPI", name="urllib3", purl="pkg:pypi/urllib3"),
                ranges=[
                    dict(
                        type="ECOSYSTEM",
                        events=[dict(introduced="0"), dict(fixed="1.26.6")],
                    )
                ],
            )
        ],
    )
    request = dict(
        admitted_report=dict(
            repo="authored/example", commit="a" * 40, dependency_inventory=inventory
        ),
        scope=dict(
            repository="authored/example",
            revision="a" * 40,
            inventory_sha256=hashlib.sha256(encoded(inventory).encode()).hexdigest(),
            component_ref=inventory["components"][0]["source_ref"],
        ),
        snapshot="b" * 64,
        records=[
            dict(
                source="osv:authored", format="osv", id=advisory["id"], record=advisory
            )
        ],
    )
    input_path, receipt_path = output / "request.json", output / "receipt.json"

    def write(path, value):
        path.write_text(
            json.dumps(value, indent=2) + "\n", encoding="utf-8", newline="\n"
        )

    write(input_path, request)
    assert (
        cli(["assess", "--input", str(input_path), "--output", str(receipt_path)]) == 0
    )
    assert (
        cli(["verify", "--input", str(input_path), "--receipt", str(receipt_path)]) == 0
    )
    receipt = json.loads(receipt_path.read_text())
    assert receipt["assessment"]["aggregate"] == "affected_range_match"
    rejected = {}
    for field in ("scope", "source", "catalog_snapshot", "input", "physical_digest"):
        changed = copy.deepcopy(request)
        if field == "scope":
            changed["scope"]["revision"] = "c" * 40
        elif field == "source":
            changed["records"][0]["source"] = "different-source"
        elif field == "catalog_snapshot":
            changed["snapshot"] = "c" * 64
        elif field == "physical_digest":
            changed = copy.deepcopy(receipt)
            changed["assessment"]["catalog_database_sha256"] = "c" * 64
        else:
            changed["records"][0]["record"]["affected"][0]["ranges"][0]["events"][1][
                "fixed"
            ] = "1.0"
        altered = output / "altered.json"
        write(altered, changed)
        rejected[field] = (
            cli(
                [
                    "verify",
                    "--input",
                    str(input_path if field == "physical_digest" else altered),
                    "--receipt",
                    str(altered if field == "physical_digest" else receipt_path),
                ]
            )
            != 0
        )
    assert all(rejected.values()) and inventory == original
    (output / "altered.json").unlink()
    write(
        output / "verification.json",
        dict(
            mode="authored_offline_fixture",
            verified=True,
            tampering_rejected=rejected,
            inventory_unchanged=True,
            assessment_sha256=receipt["sha256"],
            original_source_sha256=hashlib.sha256(
                encoded(advisory).encode()
            ).hexdigest(),
            catalog_mode="authored logical identifier; no database used",
            admitted_report_mode="authored report wrapper; not operational server admission",
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    run(Path(parser.parse_args().output))
