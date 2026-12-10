"""Substantive H16 public build/recompute vectors."""

import copy
import itertools
import unittest
from app.intelligence_coverage import build_coverage, verify_coverage
from intelligence_r4_fixtures import pair, request, osv, conflicting
from app.dependency_assessment import assess


class CoverageTest(unittest.TestCase):
    def checked(self, inputs, receipt):
        value = build_coverage(inputs, receipt)
        self.assertTrue(verify_coverage(value, inputs, receipt))
        self.assertEqual(value["evidence"]["assessment_sha256"], receipt["sha256"])
        self.assertTrue(value["evidence"]["review_required"])
        return value["evidence"]

    def test_C01_exact_match(self):
        value = self.checked(*pair())
        self.assertIn("affected_evidence", value["categories"])
        self.assertEqual(value["availability"]["present"], 1)
        self.assertFalse(value["availability"]["comprehensive_coverage"])

    def test_C02_missing_data(self):
        value = self.checked(*pair([]))
        self.assertIn("missing_record", value["categories"])
        self.assertEqual(value["availability"]["state"], "not_observed")
        row = dict(
            source="osv",
            id="x_MISSING",
            record=dict(id="x_MISSING", missing_from_snapshot=True),
        )
        value = self.checked(*pair([row]))
        self.assertEqual(value["availability"]["missing"], 1)
        self.assertNotIn("not_affected_evidence", value["categories"])

    def test_C03_conflict(self):
        value = self.checked(*conflicting())
        self.assertIn("conflicting_source_evidence", value["categories"])
        self.assertEqual(value["agreement"]["conflicting_groups"], 1)
        self.assertEqual(value["availability"]["present"], 2)

    def test_C04_duplicate(self):
        row = osv(matched=True)
        a = self.checked(*pair([row]))
        b = self.checked(*pair([row, copy.deepcopy(row)]))
        self.assertEqual(a["records"], b["records"])
        self.assertNotEqual(a["assessment_sha256"], b["assessment_sha256"])
        changed = copy.deepcopy(row)
        changed["record"]["summary"] = "different"
        with self.assertRaises(ValueError):
            assess(**request([row, changed]))

    def test_C05_permutation(self):
        rows = [osv(matched=True), osv("x_OTHER", matched=False)]
        values = [self.checked(*pair(list(p))) for p in itertools.permutations(rows)]
        self.assertEqual(values[0]["records"], values[1]["records"])
        self.assertEqual(values[0]["groups"], values[1]["groups"])
        self.assertNotEqual(
            values[0]["assessment_sha256"], values[1]["assessment_sha256"]
        )

    def test_C06_truncation(self):
        row = osv(matched=True)
        row["record"]["affected_retained"] = False
        value = self.checked(*pair([row]))
        self.assertIn("source_projection_incomplete", value["categories"])
        self.assertNotIn("affected_evidence", value["categories"])

    def test_C07_cutoff_absent_and_future(self):
        row = osv(matched=True)
        row["record"]["withdrawn"] = "2027-01-01T00:00:00Z"
        a = self.checked(*pair([row], as_of=None))
        b = self.checked(*pair([row]))
        self.assertIn("cutoff_absent", a["categories"])
        self.assertIn("future_withdrawal", b["categories"])

    def test_C08_tampered_digest(self):
        inputs, receipt = pair()
        bad = copy.deepcopy(receipt)
        bad["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            build_coverage(inputs, bad)
        companion = build_coverage(inputs, receipt)
        companion["evidence"]["availability"]["present"] = 0
        self.assertFalse(verify_coverage(companion, inputs, receipt))

    def test_C09_scope_mismatch(self):
        inputs, receipt = pair()
        changed = copy.deepcopy(inputs)
        changed["scope"]["revision"] = "b" * 40
        with self.assertRaises(ValueError):
            build_coverage(changed, receipt)

    def test_C10_unsupported_range(self):
        row = osv(matched=True)
        row["record"]["affected"][0]["ranges"][0]["type"] = "GIT"
        value = self.checked(*pair([row]))
        self.assertIn("unsupported_range", value["categories"])
        self.assertNotIn("not_affected_evidence", value["categories"])

    def test_C11_missing_version_and_identity(self):
        inputs, _ = pair()
        inputs["component"].pop("version")
        value = self.checked(inputs, assess(**inputs))
        self.assertIn("missing_version", value["categories"])
        self.assertIn("no_exact_identity", value["categories"])

    def test_C12_ambiguous_aliases_and_nonmatch(self):
        row = osv(matched=False, aliases=["CVE-2026-1000", "CVE-2026-1001"])
        value = self.checked(*pair([row]))
        self.assertIn("ambiguous_aliases", value["categories"])
        self.assertIn("not_affected_evidence", value["categories"])

    def test_C13_private_payload_not_serialized(self):
        inputs, _ = pair()
        inputs["scope"]["repository"] = "PRIVATE_REPOSITORY_SENTINEL"
        inputs["records"][0]["record"]["details"] = "PRIVATE_SOURCE_SENTINEL"
        inputs["records"][0]["provenance"] = {
            "credential": "PRIVATE_CREDENTIAL_SENTINEL"
        }
        receipt = assess(**inputs)
        from app.cpe_snapshot import encoded

        serialized = encoded(build_coverage(inputs, receipt))
        for marker in (
            "PRIVATE_REPOSITORY_SENTINEL",
            "PRIVATE_SOURCE_SENTINEL",
            "PRIVATE_CREDENTIAL_SENTINEL",
        ):
            self.assertNotIn(marker, serialized)
        self.assertTrue(
            verify_coverage(build_coverage(inputs, receipt), inputs, receipt)
        )

    def test_C14_physical_inventory_and_policy_bound(self):
        inputs, receipt = pair(catalog_database_sha256="d" * 64)
        value = build_coverage(inputs, receipt)
        for field, new in [
            ("snapshot", "e" * 64),
            ("catalog_database_sha256", "e" * 64),
            ("as_of", None),
        ]:
            changed = copy.deepcopy(inputs)
            changed[field] = new
            self.assertFalse(verify_coverage(value, changed, receipt))
        stale = copy.deepcopy(receipt)
        stale["assessment"]["policy"] = "stale"
        self.assertFalse(verify_coverage(value, inputs, stale))

    def test_C15_budget_and_unexpected_input(self):
        inputs, receipt = pair()
        inputs["unexpected"] = "x"
        with self.assertRaises(ValueError):
            build_coverage(inputs, receipt)
        inputs, receipt = pair()
        inputs["records"] *= 101
        with self.assertRaises(ValueError):
            build_coverage(inputs, receipt)

    def test_C16_unsupported_ecosystem(self):
        row = osv(matched=True)
        row["record"]["affected"][0]["package"] = dict(
            ecosystem="Maven", name="example:library"
        )
        inputs, _ = pair([row])
        inputs["component"].update(
            purl="pkg:maven/example/library@1.2.0", version="1.2.0"
        )
        value = self.checked(inputs, assess(**inputs))
        self.assertIn("unsupported_ecosystem", value["categories"])
        self.assertNotIn("not_affected_evidence", value["categories"])
