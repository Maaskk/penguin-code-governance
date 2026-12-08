import unittest
from app.sql_review_ranking import build_features,rank,compare
from app.sqli_benchmark import RULES

class ReviewRankingTest(unittest.TestCase):
    def setUp(self):
        self.names=[f"BenchmarkTest{i:05d}.java" for i in range(4)]
        self.manifest=[{"file":n,"sha256":"a"*64} for n in self.names]
        self.doc={"errors":[],"paths":{"scanned":self.names},"results":[
            {"path":self.names[0],"check_id":RULES[0]},{"path":self.names[0],"check_id":RULES[1]},
            {"path":self.names[1],"check_id":RULES[0]}]}
        self.rows=[{"file":self.names[2],"line":8,"kind":"jdbc_call","detail":"execute","sha256":"a"*64}]
        self.links=[{"file":self.names[2],"read_line":4,"sink_line":8,"method":"execute",
                     "origin":"identifier_origin","status":"local_may_dependency","sha256":"a"*64}]
        self.labels=dict(zip(self.names,[False,True,True,False]))
    def features(self):
        return build_features(self.doc,self.manifest,self.links,self.rows)
    def test_equal_budget(self):
        result=compare(self.features(),self.labels,(1,2,4))
        self.assertEqual(result["comparisons"][0]["delta_positive_cases"],1)
        self.assertEqual(result["comparisons"][-1]["delta_positive_cases"],0)
        self.assertEqual(result["unflagged_identifier_positive_cases"],1)
    def test_all_cases_retained_and_order_label_free(self):
        features=self.features()
        for policy in ("scanner_only","evidence_priority"):
            self.assertEqual(set(rank(features,policy)),set(self.names))
        self.assertEqual(rank(features,"evidence_priority")[0],self.names[2])
    def test_no_witness_same_order(self):
        self.links=[]
        features=self.features()
        self.assertEqual(rank(features,"evidence_priority"),rank(features,"scanner_only"))
    def test_bad_source_or_sink_rejected(self):
        self.links[0]["sha256"]="b"*64
        with self.assertRaises(ValueError):
            self.features()
        self.links[0]["sha256"]="a"*64
        self.links[0]["sink_line"]=9
        with self.assertRaises(ValueError):
            self.features()
    def test_negative_witness_can_reduce_yield(self):
        labels=dict(self.labels)
        labels[self.names[0]]=True
        labels[self.names[2]]=False
        self.assertEqual(compare(self.features(),labels,(1,))["comparisons"][0]["delta_positive_cases"],-1)
