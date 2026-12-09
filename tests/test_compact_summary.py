import unittest
from benchmark.compact_summary import compact


class CompactTest(unittest.TestCase):
    def test_compact_keeps_counts_status_and_omits_payload(self):
        r=compact({"status":"offline_checks_passed","tests":[{"suite":"a","status":"passed","tests":4,"skipped":0}],
                   "release_rehearsal":{"status":"verified","events_after":9,"candidate_payload":"PRIVATE"},
                   "dojo_preflight":{"status":"insufficient_planning_budget","checks":{"cpu_budget":True}}})
        self.assertEqual(r["tests_in_passing_suites"],4)
        self.assertEqual(r["release_rehearsal"]["events_after"],9)
        self.assertNotIn("PRIVATE",str(r))
        self.assertFalse(r["production_approved"])

    def test_failed_suite_not_counted_as_passed(self):
        r=compact({"status":"tests_failed","tests":[{"suite":"a","status":"failed","tests":7,"skipped":1}]})
        self.assertEqual(r["tests_in_passing_suites"],0)
        self.assertEqual(r["tests_total"],7)
        self.assertEqual(r["failed_suites"],["a"])
        self.assertEqual(r["skipped"],1)
