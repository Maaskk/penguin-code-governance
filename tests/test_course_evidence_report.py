import unittest
from app.course_evidence_report import reconcile,html_report
from app.course_sast import expected,view_for

ROW={"case":"c1","V1":{"scanner_observations":[{"tool":"semgrep","severity":"error"},{"tool":"pmd","severity":"warning"}],"priority":"error"},
     "V2":{"scanner_disagreement":True,"priority":"error","asvs_requirement":"v5.0.0-11.4.1",
           "observations":["weak_digest_named_call"],"applicability":"insufficient_evidence",
           "security_purpose":"unresolved","citation_ids":["c1"]}}
FEEDBACK={"inspect_digest_source":{"observation":"weak_digest_named_call","security_purpose":"unresolved"},
          "inspect_asvs_requirement":{"requirement":"v5.0.0-11.4.1"}}

def fixture():
    raw=dict(expected(view_for(ROW),FEEDBACK),disagreement=False)
    return {"feedback":{"status":"executed","results":FEEDBACK},"revision":{"status":"accepted","value":raw}}

class CourseEvidenceReportTest(unittest.TestCase):
    def test_preserve_original_score_and_correction(self):
        data=fixture()
        record=reconcile(ROW,data)
        self.assertEqual(record["original_model_score"]["passed"],7)
        self.assertFalse(data["revision"]["value"]["disagreement"])
        self.assertTrue(record["evidence_authoritative_record"]["disagreement"])
        self.assertEqual(record["automatic_decisions"],0)

    def test_reject_unverified_feedback(self):
        data=fixture();data["feedback"]["status"]="skipped"
        with self.assertRaises(ValueError):
            reconcile(ROW,data)

    def test_reject_contradictory_baseline(self):
        row=dict(ROW,V2=dict(ROW["V2"],scanner_disagreement=False))
        with self.assertRaises(ValueError):
            reconcile(row,fixture())

    def test_html_escapes_values(self):
        record=reconcile(ROW,fixture())
        record["source_citation_ids"]=["<script>alert(1)</script>"]
        summary={"workflow":{"accepted_model_responses":5,"reported_tokens":10,"provider_attempts":[]},
                 "objective_evaluation":{"scores":{"revision_post":{"passed":7}}}}
        page=html_report(summary,record)
        self.assertNotIn("<script>",page)
        self.assertIn("&lt;script&gt;",page)
