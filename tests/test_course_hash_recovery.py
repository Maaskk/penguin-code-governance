import unittest
from benchmark.course_hash_recovery import predictions,summarize

def row(name,classification="weak_digest_candidate",resource="supported",flow="supported"):
    return {"file":name,"classification":classification,"resource_status":resource,
            "flow_status":flow,"citation_ids":["fixture"]}

class CourseHashRecoveryTest(unittest.TestCase):
    def test_recovery_and_no_double_count(self):
        result=summarize({"a":True,"b":True,"c":False},{"a"},
                         [row("a"),row("b"),row("c","outside_weak_list")])
        self.assertEqual(result["hybrid"]["tp"],2)
        self.assertEqual(result["hybrid"]["fp"],0)
        self.assertEqual(result["additional_flagged_files"],["b"])
        self.assertEqual(result["recovered_baseline_misses"],["b"])

    def test_unsupported_or_conflicting_not_promoted(self):
        self.assertEqual(predictions(["a","b"],[
            row("a",flow="insufficient_evidence"),row("b",resource="contradicted")]),set())

    def test_duplicate_and_outside_scope(self):
        for rows in ([row("a"),row("a")],[row("b")]):
            with self.assertRaises(ValueError):
                predictions(["a"],rows)

    def test_missing_citations_rejected(self):
        with self.assertRaises(ValueError):
            predictions(["a"],[dict(row("a"),citation_ids=[])])

    def test_false_positive_retained(self):
        result=summarize({"a":True,"b":False},{"a"},[row("b")])
        self.assertEqual(result["hybrid"]["fp"],1)
        self.assertEqual(result["additional_false_positive_files"],["b"])
