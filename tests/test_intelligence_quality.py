"""Additional identity, binding and end-to-end inventory tests."""

from contextlib import redirect_stdout
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app.cpe_snapshot import encoded, sha_file
from app.dependency_assessment import assess, verify, osv_status, identity
from app.intelligence_cli import prepare_inputs, main, CatalogBatch
from app.snapshot_session import VerifiedDatabase
from app.dependency_assessment import cpe_match
from test_dependency_assessment import CPE
from test_intelligence_r2 import osv, nvd, mapping, result, SCOPE, COMPONENT, SNAPSHOT


class IntelligenceQualityTest(unittest.TestCase):
    def test_cpe_escaped_literal_equivalence(self):
        left = CPE.replace("service", r"ser\.vice")
        right = CPE.replace("service", "ser.vice")
        self.assertTrue(cpe_match(left, right))
        self.assertIsNone(cpe_match(CPE.replace("service", "serv*"), CPE))

    def test_explicit_versions_use_ecosystem_equivalence(self):
        component = dict(
            purl="pkg:pypi/example@1.0.0",
            version="1.0.0",
            source_ref=COMPONENT["source_ref"],
        )
        row = dict(
            source="osv",
            id="x_FIXTURE-3",
            record=dict(
                id="x_FIXTURE-3",
                affected=[
                    dict(
                        package=dict(ecosystem="PyPI", name="example"), versions=["1.0"]
                    )
                ],
            ),
        )
        self.assertEqual(
            assess(component, [row], SCOPE, SNAPSHOT)["assessment"]["aggregate"],
            "affected_range_match",
        )
        row["record"]["affected"][0]["versions"] = ["not-a-version"]
        self.assertEqual(
            assess(component, [row], SCOPE, SNAPSHOT)["assessment"]["aggregate"],
            "unknown",
        )

    def test_invalid_withdrawal_remains_unknown(self):
        row = osv(matched=True)
        row["record"]["withdrawn"] = {"invalid": True}
        self.assertEqual(result([row])["aggregate"], "unknown")

    def test_alias_collision_is_not_proven_identity(self):
        rows = [
            osv(aliases=["CVE-2026-1000", "CVE-2026-1001"]),
            nvd(),
            nvd("CVE-2026-1001"),
        ]
        receipt = result(rows, mapping=mapping())
        self.assertEqual(len(receipt["advisory_groups"]), 3)
        self.assertEqual(receipt["component_summary"]["conflict"], 0)

    def test_identical_source_duplicate_is_deduplicated(self):
        row = osv(matched=True)
        receipt = result([row, copy.deepcopy(row)])
        self.assertEqual(len(receipt["advisory_results"]), 1)
        self.assertEqual(receipt["component_summary"]["affected_range_match"], 1)

    def test_valid_package_purl_and_versioned_purl(self):
        row = osv(matched=True)
        package = row["record"]["affected"][0]["package"]
        package["purl"] = "pkg:npm/example"
        self.assertEqual(result([row])["aggregate"], "affected_range_match")
        package["purl"] = "pkg:npm/example@1.2.0"
        self.assertEqual(result([row])["aggregate"], "unknown")

    def test_asserted_mapping_is_not_reviewed(self):
        evidence = mapping()
        evidence["status"] = "asserted"
        self.assertEqual(result([nvd()], mapping=evidence)["aggregate"], "unknown")

    def test_withdrawn_alias_does_not_group_active_record(self):
        row = osv(aliases=["CVE-2026-1000"])
        row["record"]["withdrawn"] = "2026-01-01T00:00:00Z"
        receipt = result([row, nvd()], mapping=mapping(), as_of="2026-12-10T00:00:00Z")
        self.assertEqual(len(receipt["advisory_groups"]), 2)
        self.assertEqual(receipt["component_summary"]["inactive_record"], 1)

    def test_no_attribute_error_for_malformed_shapes(self):
        for bad in (None, 1, [], {}, "bad"):
            row = osv()
            row["record"]["affected"] = [bad]
            self.assertEqual(result([row])["aggregate"], "unknown")
        self.assertFalse(
            verify({"assessment": None}, COMPONENT, [osv()], SCOPE, SNAPSHOT)
        )

    def test_replacement_during_read_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "a.sqlite"
            other = root / "b.sqlite"
            for file in (path, other):
                with sqlite3.connect(file) as db:
                    db.execute("CREATE TABLE values_table(id INTEGER)")
            with self.assertRaises(ValueError):
                with VerifiedDatabase(path, expected_sha256=sha_file(path)) as session:
                    session.db.execute("SELECT * FROM values_table").fetchall()
                    os.replace(other, path)

    def test_catalog_hashes_once_per_bounded_batch(self):
        from test_vulnerability_catalog import fixture_inputs
        from app.vulnerability_catalog import build

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "catalog.sqlite"
            manifest = build(path, fixture_inputs(), "2026-01-01")
            original = VerifiedDatabase._digest
            with patch.object(
                VerifiedDatabase, "_digest", autospec=True, side_effect=original
            ) as hashes:
                with CatalogBatch(path, manifest["snapshot"]) as batch:
                    batch.records([])
                    batch.records([])
                self.assertEqual(hashes.call_count, 2)

    def test_inventory_cli_end_to_end_and_admission_binding(self):
        from app.dependency_inventory import project
        from test_dependency_inventory import fixture_payloads

        inventory = project(fixture_payloads())
        original = copy.deepcopy(inventory)
        component = inventory["components"][0]
        scope = dict(
            repository="authored/inventory",
            revision="a" * 40,
            inventory_sha256=hashlib.sha256(encoded(inventory).encode()).hexdigest(),
            component_ref=component["source_ref"],
        )
        advisory = dict(
            source="osv",
            id="x_FIXTURE-2",
            record=dict(
                id="x_FIXTURE-2",
                affected=[
                    dict(
                        package=dict(ecosystem="PyPI", name=component["name"]),
                        ranges=[
                            dict(
                                type="ECOSYSTEM",
                                events=[dict(introduced="0"), dict(fixed="2.0")],
                            )
                        ],
                    )
                ],
            ),
        )
        request = dict(
            admitted_report=dict(
                repo=scope["repository"],
                commit=scope["revision"],
                dependency_inventory=inventory,
            ),
            scope=scope,
            snapshot=SNAPSHOT,
            records=[advisory],
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_path = root / "request.json"
            receipt_path = root / "receipt.json"
            input_path.write_text(encoded(request))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(
                        [
                            "assess",
                            "--input",
                            str(input_path),
                            "--output",
                            str(receipt_path),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        [
                            "verify",
                            "--input",
                            str(input_path),
                            "--receipt",
                            str(receipt_path),
                        ]
                    ),
                    0,
                )
            receipt = json.loads(receipt_path.read_text())
            self.assertEqual(receipt["assessment"]["aggregate"], "affected_range_match")
            changed = copy.deepcopy(request)
            changed["scope"]["revision"] = "b" * 40
            with self.assertRaises(ValueError):
                prepare_inputs(changed)
            changed = copy.deepcopy(receipt)
            changed["assessment"]["comparators"]["packaging"] = "unexpected"
            prepared = prepare_inputs(request)
            self.assertFalse(verify(changed, **prepared))
            self.assertEqual(inventory, original)
