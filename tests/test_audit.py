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
