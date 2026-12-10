"""H18 pure-interface tamper, replay, scope, ordering and exposure vectors."""

import copy
import unittest
from app.cpe_snapshot import encoded
from app.dependency_assessment import assess
from app.intelligence_coverage import build_coverage
from app.intelligence_tool_evidence import build_tool_evidence, verify_tool_evidence
from intelligence_r4_fixtures import pair, osv, conflicting


class ToolEvidenceTest(unittest.TestCase):
    def prepared(self, p=None, role="A3"):
        inputs, receipt = p or pair()
        coverage = build_coverage(inputs, receipt)
        result = build_tool_evidence(inputs, receipt, coverage, role=role)
        self.assertTrue(
            verify_tool_evidence(result, inputs, receipt, coverage, role=role)
        )
        self.assertTrue(result["evidence"]["human_review_required"])
        return inputs, receipt, coverage, result

    def test_T01_candidate_review(self):
        *_, result = self.prepared()
        self.assertEqual(result["evidence"]["status"], "candidate_review")
        self.assertEqual(result["evidence"]["summary"]["affected_evidence"], 1)
        self.assertEqual(result["evidence"]["automatic_decisions"], 0)

    def test_T02_conflicting_records(self):
        *_, result = self.prepared(conflicting())
        self.assertEqual(result["evidence"]["status"], "conflict")
        self.assertEqual(result["evidence"]["summary"]["conflicting_groups"], 1)

    def test_T03_component_swap(self):
        inputs, receipt, coverage, result = self.prepared()
        inputs = copy.deepcopy(inputs)
        inputs["component"]["version"] = "9.0.0"
        inputs["component"]["purl"] = "pkg:npm/example@9.0.0"
        self.assertFalse(
            verify_tool_evidence(result, inputs, receipt, coverage, role="A3")
        )

    def test_T04_revision_swap(self):
        inputs, receipt, coverage, result = self.prepared()
        inputs = copy.deepcopy(inputs)
        inputs["scope"]["revision"] = "d" * 40
        self.assertFalse(
            verify_tool_evidence(result, inputs, receipt, coverage, role="A3")
        )

    def test_T05_cutoff_swap(self):
        inputs, receipt, coverage, result = self.prepared()
        inputs = copy.deepcopy(inputs)
        inputs["as_of"] = "2026-12-11T00:00:00Z"
        self.assertFalse(
            verify_tool_evidence(result, inputs, receipt, coverage, role="A3")
        )

    def test_T06_catalog_swap(self):
        for key in ("snapshot", "catalog_database_sha256"):
            inputs, receipt, coverage, result = self.prepared()
            changed = copy.deepcopy(inputs)
            changed[key] = "f" * 64
            self.assertFalse(
                verify_tool_evidence(result, changed, receipt, coverage, role="A3")
            )

    def test_T07_missing_fields(self):
        inputs, receipt, coverage, result = self.prepared()
        for field in ("sha256", "evidence"):
            bad = copy.deepcopy(coverage)
            bad.pop(field)
            self.assertFalse(
                verify_tool_evidence(result, inputs, receipt, bad, role="A3")
            )
        bad = copy.deepcopy(inputs)
        bad.pop("scope")
        self.assertFalse(
            verify_tool_evidence(result, bad, receipt, coverage, role="A3")
        )

    def test_T08_tampered_digests(self):
        inputs, receipt, coverage, result = self.prepared()
        bad = copy.deepcopy(result)
        bad["sha256"] = "0" * 64
        self.assertFalse(
            verify_tool_evidence(bad, inputs, receipt, coverage, role="A3")
        )
        bad = copy.deepcopy(coverage)
        bad["sha256"] = "0" * 64
        self.assertFalse(verify_tool_evidence(result, inputs, receipt, bad, role="A3"))

    def test_T09_stale_policy(self):
        inputs, receipt, coverage, result = self.prepared()
        bad = copy.deepcopy(receipt)
        bad["assessment"]["policy"] = "dependency-assessment-identity-v2"
        self.assertFalse(verify_tool_evidence(result, inputs, bad, coverage, role="A3"))
        bad = copy.deepcopy(result)
        bad["evidence"]["policy"] = "old-tool-policy"
        self.assertFalse(
            verify_tool_evidence(bad, inputs, receipt, coverage, role="A3")
        )

    def test_T10_ordering(self):
        rows = [osv(matched=True), osv("x_OTHER", matched=False)]
        a = self.prepared(pair(rows))
        b = self.prepared(pair(list(reversed(rows))))
        self.assertEqual(a[3]["evidence"]["summary"], b[3]["evidence"]["summary"])
        self.assertEqual(
            a[3]["evidence"]["next_review"], b[3]["evidence"]["next_review"]
        )
        # Exact R3 digest is order-bound, so replay across the permutation is invalid.
        self.assertFalse(verify_tool_evidence(a[3], *b[:3], role="A3"))

    def test_T11_truncation(self):
        row = osv(matched=True)
        row["record"]["affected_retained"] = False
        *_, result = self.prepared(pair([row]))
        self.assertEqual(result["evidence"]["status"], "insufficient_evidence")

    def test_T12_missing_cutoff(self):
        *_, result = self.prepared(pair(as_of=None))
        self.assertEqual(result["evidence"]["status"], "insufficient_evidence")

    def test_T13_receipt_replay(self):
        inputs, receipt, coverage, result = self.prepared()
        self.assertEqual(
            build_tool_evidence(inputs, receipt, coverage, role="A3"), result
        )
        self.assertFalse(
            verify_tool_evidence(result, inputs, receipt, coverage, role="A4")
        )
        other = pair([osv("x_OTHER", matched=True)])
        self.assertFalse(
            verify_tool_evidence(result, *other, build_coverage(*other), role="A3")
        )

    def test_T14_private_text_exposure(self):
        inputs, _ = pair()
        inputs["scope"]["repository"] = "PRIVATE_REPO_SENTINEL"
        inputs["records"][0]["record"]["details"] = "PRIVATE_RAW_SENTINEL"
        inputs["records"][0]["provenance"] = {"token": "PRIVATE_TOKEN_SENTINEL"}
        receipt = assess(**inputs)
        *_, result = self.prepared((inputs, receipt), role="A4")
        text = encoded(result)
        for marker in (
            "PRIVATE_REPO_SENTINEL",
            "PRIVATE_RAW_SENTINEL",
            "PRIVATE_TOKEN_SENTINEL",
        ):
            self.assertNotIn(marker, text)
        self.assertNotIn("details", text)

    def test_T15_absence_not_safety(self):
        *_, result = self.prepared(pair([]))
        self.assertEqual(result["evidence"]["status"], "not_assessed")
        self.assertFalse(result["evidence"]["summary"]["comprehensive_coverage"])

    def test_T16_positive_plus_missing(self):
        missing = dict(
            source="osv",
            id="x_MISSING",
            record=dict(id="x_MISSING", missing_from_snapshot=True),
        )
        *_, result = self.prepared(pair([osv(matched=True), missing]))
        self.assertEqual(result["evidence"]["status"], "insufficient_evidence")
        self.assertEqual(result["evidence"]["summary"]["affected_evidence"], 1)
        self.assertIn(
            "retain_independent_positive_evidence", result["evidence"]["next_review"]
        )

    def test_T17_nonmatch_not_global_clearance(self):
        *_, result = self.prepared(pair([osv(matched=False)]))
        self.assertEqual(result["evidence"]["status"], "candidate_review")
        self.assertIn(
            "do_not_infer_exploitability_or_global_safety",
            result["evidence"]["next_review"],
        )

    def test_T18_role_and_future_withdrawal(self):
        inputs, receipt = pair()
        with self.assertRaises(ValueError):
            build_tool_evidence(
                inputs, receipt, build_coverage(inputs, receipt), role="A1"
            )
        row = osv(matched=True)
        row["record"]["withdrawn"] = "2027-01-01T00:00:00Z"
        *_, result = self.prepared(pair([row]))
        self.assertEqual(result["evidence"]["status"], "insufficient_evidence")
