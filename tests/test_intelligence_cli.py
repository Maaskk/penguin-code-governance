from contextlib import redirect_stdout
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from app.intelligence_cli import main, read_json, catalog_records, inventory_component
from test_dependency_assessment import COMPONENT, SCOPE


class IntelligenceCliTest(unittest.TestCase):
    def test_inventory_contract_preserved(self):
        from app.dependency_inventory import project
        from test_dependency_inventory import fixture_payloads

        inventory = project(fixture_payloads())
        before = copy.deepcopy(inventory)
        reference = inventory["components"][0]["source_ref"]
        self.assertEqual(
            inventory_component(inventory, reference), inventory["components"][0]
        )
        self.assertEqual(inventory, before)
        with self.assertRaises(ValueError):
            inventory_component(inventory, "missing")

    def test_roundtrip_and_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_file = root / "input.json"
            output = root / "receipt.json"
            input_file.write_text(
                json.dumps(
                    dict(
                        component=COMPONENT, records=[], scope=SCOPE, snapshot="c" * 64
                    )
                )
            )
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(
                        ["assess", "--input", str(input_file), "--output", str(output)]
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        ["verify", "--input", str(input_file), "--receipt", str(output)]
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        ["assess", "--input", str(input_file), "--output", str(output)]
                    ),
                    2,
                )
                changed = read_json(output)
                changed["assessment"]["aggregate"] = "affected_range_match"
                output.write_text(json.dumps(changed))
                self.assertEqual(
                    main(
                        ["verify", "--input", str(input_file), "--receipt", str(output)]
                    ),
                    1,
                )

    def test_duplicate_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text('{"a":1,"a":2}')
            with self.assertRaises(ValueError):
                read_json(path)

    def test_catalog_adapter_read_only(self):
        from test_vulnerability_catalog import fixture_inputs
        from app.vulnerability_catalog import build
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "catalog.sqlite"
            result = build(path, fixture_inputs(), "2026-01-01")
            before = hashlib.sha256(path.read_bytes()).hexdigest()
            missing = catalog_records(
                path,
                result["snapshot"],
                [dict(kind="advisories", id="CVE-2099-1000", source="nvd")],
            )
            self.assertTrue(missing[0]["record"]["missing_from_snapshot"])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), before)
            with self.assertRaises(ValueError):
                catalog_records(path, "f" * 64, [])
