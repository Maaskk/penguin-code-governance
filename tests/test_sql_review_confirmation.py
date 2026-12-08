import unittest
from pathlib import Path
from app.sqli_benchmark import select_cohort
from app.sqli_disjoint import select_disjoint
from app.sql_review_confirmation import select_confirmation,frozen_policy,evaluate,BUDGETS

class ReviewConfirmationTest(unittest.TestCase):
    def labels(self,count=300):
        return "".join(f"BenchmarkTest{i:05d},sqli,{'true' if i%2 else 'false'},89\n" for i in range(count)).encode()
    def test_disjoint_deterministic_balanced(self):
        raw=self.labels()
        labels=select_confirmation(raw)
        self.assertEqual(len(labels),100)
        self.assertEqual(sum(labels.values()),50)
        self.assertFalse(set(labels)&(set(select_cohort(raw))|set(select_disjoint(raw))))
        self.assertEqual(labels,select_confirmation(raw))
    def test_insufficient_candidates(self):
        with self.assertRaises(ValueError):
            select_confirmation(self.labels(200))
    def test_frozen_source(self):
        result=frozen_policy(Path(__file__).resolve().parents[1])
        self.assertEqual(len(result["sha256"]),7)
    def test_no_witness_no_improvement(self):
        labels=select_confirmation(self.labels())
        manifest=[{"file":n,"sha256":"a"*64} for n in labels]
        doc={"errors":[],"paths":{"scanned":list(labels)},"results":[]}
        result=evaluate(doc,manifest,[],[],labels)
        self.assertEqual([r["budget"] for r in result["comparisons"]],list(BUDGETS))
        self.assertEqual([r["delta_positive_cases"] for r in result["comparisons"]],[0,0])
