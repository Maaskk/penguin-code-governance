import unittest
from app.sast_feedback_baseline import revise,markdown

BEFORE={"case":"c1","priority":"error","disagreement":True,"scanner_observations":[]}
class SASTFeedbackBaselineTest(unittest.TestCase):
    def test_supported_syntax_not_verdict(self):
        signal={"status":"syntactic_observation","observations":["weak_digest_named_call"],"citations":[{"id":"c"}]}
        result=revise(BEFORE,signal)
        self.assertEqual(result["applicability"],"insufficient_evidence")
        self.assertEqual(result["priority"],"error")
        self.assertEqual(result["citation_ids"],["c"])
        self.assertIsNone(result["decision"])
    def test_unresolved_stays_unresolved(self):
        result=revise(BEFORE,{"status":"insufficient_evidence","observations":[],"citations":[]})
        self.assertEqual(result["security_purpose"],"unresolved")
        self.assertTrue(result["review_required"])
    def test_citation_required(self):
        with self.assertRaises(ValueError):
            revise(BEFORE,{"status":"syntactic_observation","observations":["weak_digest_named_call"],"citations":[]})
    def test_report_preserves_uncertainty(self):
        result=revise(BEFORE,{"status":"not_routed","observations":[],"citations":[]})
        row={"case":"c1","file":"Test.java","line":1,"V1":BEFORE,"V2":result}
        text=markdown(row,"a"*40)
        self.assertIn("insufficient_evidence",text)
        self.assertIn("v5.0.0-11.4.1",text)
        self.assertIn("no automatic decision",text)
