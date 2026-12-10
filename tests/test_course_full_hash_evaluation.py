import unittest
from benchmark.course_full_hash_evaluation import collect,score_arms

PATH="src/Test.java"

def fixture():
    return {"analyzer_status":"completed","discovery":{"discovered":True,"scope":[{"path":PATH}],
            "candidates":[{"path":PATH,"status":"unresolved","evidence_status":"git_bound","citation_id":"c"}]},
            "investigations":[{"path":PATH,"line":3,"status":"configuration_claims_supported","reason":"local_witness_only",
              "discovery_citation_id":"c","binding":{"analyzer_classification":"weak_digest_candidate"},
              "resource_claim":{"status":"supported","resource_classification":"weak_digest_candidate","citation_ids":["r"]},
              "flow_claim":{"status":"supported","citation_ids":["s"]}}]}

class CourseFullHashEvaluationTest(unittest.TestCase):
    def test_supported_candidate(self):
        literal,config,unknown,records=collect([PATH],fixture())
        self.assertEqual(config,{"Test"})
        self.assertFalse(literal or unknown)
        self.assertEqual(records[0]["citation_ids"],["r","s"])

    def test_unknown_retained(self):
        r=fixture()
        r["investigations"][0]["status"]="unresolved"
        _,config,unknown,_=collect([PATH],r)
        self.assertFalse(config)
        self.assertEqual(unknown,{"Test"})

    def test_unverified_rejected(self):
        r=fixture()
        r["investigations"][0]["flow_claim"]["status"]="contradicted"
        with self.assertRaises(ValueError):
            collect([PATH],r)

    def test_incomplete_batch_rejected(self):
        r=fixture();r["analyzer_status"]="incomplete"
        with self.assertRaises(ValueError):
            collect([PATH],r)

    def test_disjoint_score(self):
        result=score_arms({"b":True,"c":False},{"hybrid":{"a","b"}})
        self.assertEqual(result["hybrid"]["tp"],1)
        self.assertEqual(result["hybrid"]["tn"],1)
