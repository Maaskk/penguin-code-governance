import unittest
from copy import deepcopy

from app.role_workflow import coordinate, correlate


class RoleWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.ref = "a" * 64
        self.row = dict(tool="semgrep", rule="weak-java-digest", source_ref="s", location_index=0,
                        source_path="A.java", line=5, citation_id=self.ref, status="evidence_ready", severity="error")
        other = dict(self.row, tool="pmd", rule="WeakDigestLiteral", source_ref="p", severity="warning")
        self.scan = dict(commit="commit", mode="archived_scanner_replay", fresh_scanner_runs=0,
                         observations=2, evidence_ready=2, results=[self.row, other])
        self.inv = dict(commit="commit", status="evidence_ready", binding={"source":"A.java", "sink_line":5},
                        evidence={"source":{"id":self.ref}})
        self.assessment = dict(commit="commit", mode="deterministic", model_attempts=0, status="claims_supported",
                               claims={k:{"status":"supported", "citation_ids":[self.ref]} for k in ("verify_resource", "verify_flow")})

    def run_case(self, advance=None):
        return coordinate(self.scan, self.inv, advance or (lambda: self.assessment))

    def test_handoffs_and_severity_conflict(self):
        result = self.run_case()
        self.assertEqual(result["A2"]["relationship_counts"], {"candidate_shared_location":1})
        self.assertTrue(result["A2"]["groups"][0]["severity_conflict"])
        self.assertEqual(len(result["A2"]["groups"][0]["observations"]), 2)
        self.assertEqual(result["A3"]["finding_status"], "configuration_claims_supported")
        self.assertEqual(result["A4"]["status"], "insufficient_evidence")

    def test_ambiguous_and_distinct_citations(self):
        rows = self.scan["results"] + [dict(self.row, source_ref="s2")]
        self.assertEqual(len(correlate(rows)), 3)
        self.assertTrue(all(g["relationship"] == "ambiguous_same_engine" for g in correlate(rows)))
        rows[1] = dict(rows[1], citation_id="b"*64)
        self.assertEqual(len(correlate(rows)), 3)
        with self.assertRaises(ValueError):
            correlate([self.row, self.row])

    def test_bounded_decisions_and_unavailable(self):
        calls = []
        def advance():
            calls.append(1)
            return dict(self.assessment, status="paused", claims={})
        self.assertEqual(self.run_case(advance)["A3"]["finding_status"], "needs_review")
        self.assertEqual(len(calls), 2)
        self.inv["status"] = "needs_review"
        self.assertEqual(self.run_case(lambda: self.fail("must not advance"))["A3"]["finding_status"], "needs_review")

    def test_contradiction_preserved(self):
        self.assessment["claims"]["verify_flow"]["status"] = "contradicted"
        self.assertEqual(self.run_case()["A3"]["finding_status"], "claim_contradicted")

    def test_invalid_handoff(self):
        self.assessment["claims"]["verify_flow"]["citation_ids"] = ["forged"]
        with self.assertRaises(ValueError):
            self.run_case()
        self.inv["commit"] = "different"
        with self.assertRaises(ValueError):
            self.run_case()

    def test_unmatched_is_not_safe(self):
        self.inv["binding"]["sink_line"] = 9
        result = self.run_case()
        self.assertEqual(result["A2"]["related_observation_refs"], [])
        self.assertTrue(result["review_required"])
        self.assertEqual(result["A4"]["status"], "insufficient_evidence")

    def test_invalid_totals_and_in_flight(self):
        self.scan["observations"] = 3
        with self.assertRaises(ValueError):
            self.run_case()
        self.scan["observations"] = 2
        calls = []
        def advance():
            calls.append(1)
            return dict(self.assessment, status="in_flight", claims={})
        self.assertEqual(self.run_case(advance)["A3"]["finding_status"], "needs_review")
        self.assertEqual(len(calls), 1)
