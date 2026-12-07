import unittest
from app.agents import audit, markdown, sarif


class AuditTest(unittest.TestCase):
    def test_conflicting_hash_evidence_retains_originals(self):
        rows = [dict(tool=t, rule=r, severity=s, state="New", line=7, file="A.java", message="Review digest")
                for t,r,s in [("semgrep","weak-java-digest","error"),("pmd","WeakDigestLiteral","warning")]]
        report = audit(dict(title="Audit",repo="sample",commit="abc",tools={"semgrep":"complete","pmd":"complete"},findings=rows))
        self.assertEqual(len(report["reviews"]), 1)
        review = report["reviews"][0]
        self.assertTrue(review["needs_review"])
        self.assertIn("11.4.1", markdown(report))
        review["decision"] = dict(status="deferred",priority="warning",reason="Confirm digest purpose")
        self.assertIn("Confirm digest purpose", markdown(report))
        self.assertEqual(len(sarif(report)["runs"]), 2)

    def test_same_line_ambiguity_preserves_every_occurrence(self):
        rows = [dict(tool=t, rule=r, severity="warning", state="New", line=12, file="F.java",
                     message="digest", source_ref="digest#/runs/0/results/"+str(i), location_index=0)
                for i,(t,r) in enumerate([("semgrep","weak-java-digest"),("pmd","WeakDigestLiteral"),("pmd","WeakDigestLiteral")])]
        report = audit(dict(title="Test",repo="example",commit="test",tools={},findings=rows))
        self.assertEqual(len({r["id"] for r in report["reviews"]}), 3)
        self.assertTrue(all(r["correlation"]=="ambiguous_same_line" and r["needs_review"] for r in report["reviews"]))
        self.assertCountEqual([r["evidence"][0]["source_ref"] for r in report["reviews"]], [r["source_ref"] for r in rows])

    def test_unregistered_tool_cannot_borrow_a_registered_rule(self):
        rows = [dict(tool=t, rule="WeakDigestLiteral", severity="warning", state="New", line=3,
                     file="F.java", message="digest") for t in ("unregistered","pmd")]
        report = audit(dict(title="Test",repo="example",commit="test",tools={},findings=rows))
        self.assertEqual(len(report["reviews"]),2)
        self.assertIsNone(report["reviews"][0]["asvs_topic"])

    def test_asvs_reference_requires_evidence_and_stays_unassessed(self):
        row = dict(tool="semgrep", rule="weak-java-digest", severity="error", state="New", line=3,
                   file="F.java", message="digest", source_ref="sha#/runs/0/results/2", location_index=0)
        report = audit(dict(title="Test", repo="example", commit="abc", tools={}, findings=[row]))
        assessment = report["reviews"][0]["asvs_assessment"]
        self.assertEqual((assessment["id"], assessment["level"], assessment["status"]),
                         ("v5.0.0-11.4.1",1,"insufficient_evidence"))
        self.assertEqual(assessment["evidence_refs"],[row["source_ref"]])
        self.assertIn(assessment["source"],markdown(report))
