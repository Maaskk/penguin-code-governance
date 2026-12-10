import unittest
from benchmark.codeql_public_pilot import correlate

class CodeQLPublicPilotTest(unittest.TestCase):
    def test_same_line_is_candidate_not_equivalence(self):
        r=[{"file":"A.java","line":3},{"file":"A.java","line":3}]
        a=[{"file":"A.java","line":3,"rule":"java/example"}]
        result=correlate(r,a)
        self.assertEqual(result["original_locations"],1)
        self.assertEqual(result["same_start_location_candidates"],1)
        self.assertEqual(result["semantic_equivalence"],"not_assessed")

    def test_unmatched_not_false_negative(self):
        r=[{"file":"A.java","line":3}]
        result=correlate(r,[])
        self.assertEqual(result["original_locations_without_same_start"],1)
        self.assertTrue(result["unmatched_not_false_negatives"])

    def test_different_file_does_not_match(self):
        r=[{"file":"A.java","line":3}]
        a=[{"file":"B.java","line":3,"rule":"java/example"}]
        self.assertEqual(correlate(r,a)["same_start_location_candidates"],0)

    def test_memory_reserve(self):
        from benchmark.codeql_public_pilot import memory_budget
        self.assertFalse(memory_budget(3100,4096))
        self.assertTrue(memory_budget(3100,2048))
        self.assertFalse(memory_budget(3000,2048))
        self.assertFalse(memory_budget(9000,8192))
