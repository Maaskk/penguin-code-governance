import unittest
from app.sqli_disjoint import select_disjoint
from app.sqli_benchmark import select_cohort

class DisjointCohortTest(unittest.TestCase):
    def test_excludes_development_and_balances(self):
        raw="".join(f"BenchmarkTest{i:05d},sqli,{'true' if i%2 else 'false'},89\n" for i in range(200)).encode()
        result=select_disjoint(raw)
        self.assertEqual(len(result),40)
        self.assertEqual(sum(result.values()),20)
        self.assertFalse(set(result)&set(select_cohort(raw)))
        self.assertEqual(result,select_disjoint(raw))
    def test_not_enough(self):
        raw="".join(f"BenchmarkTest{i:05d},sqli,{'true' if i%2 else 'false'},89\n" for i in range(100)).encode()
        with self.assertRaises(ValueError):
            select_disjoint(raw)
