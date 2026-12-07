import unittest
from copy import deepcopy

from app.location_eval import index_oracle, score


class LocationEvalTest(unittest.TestCase):
    def setUp(self):
        self.manifest = [{"file": "A.java", "sha256": "a" * 64}, {"file": "B.java", "sha256": "b" * 64}]
        self.oracle = {"files": [dict(self.manifest[0], review_note="All local sites inspected", locations=[
            {"lines": [4, 5], "label": "positive", "reason": "weak reachable sink"},
            {"lines": [8], "label": "negative", "reason": "nonweak sink"},
            {"lines": [12], "label": "unresolved", "reason": "unknown reachability"}]),
            dict(self.manifest[1], review_note="No digest site found", locations=[])]}
        self.index, self.labels = index_oracle(self.manifest, self.oracle)

    def test_duplicates_and_accepted_multiline_location(self):
        rows = [{"file": "A.java", "line": n} for n in (4, 5, 4, 8)]
        r = score(self.index, self.labels, rows)
        self.assertEqual((r["tp"], r["fp"], r["fn"], r["raw_observations"]), (1, 1, 0, 4))
        self.assertEqual(r["precision_on_labeled_alerts"], 0.5)

    def test_unknowns_are_not_false_positives_or_true_negatives(self):
        r = score(self.index, self.labels, [{"file": "A.java", "line": n} for n in (5, 12, 20, 20)])
        self.assertEqual((r["tp"], r["fp"], r["alerted_unresolved_sites"], r["unmatched_distinct_locations"]), (1, 0, 1, 1))
        self.assertEqual(r["precision_lower_bound_over_observed_locations"], 1 / 3)
        self.assertFalse(r["complete_location_classification"])

    def test_silent_scanner_misses_positive(self):
        r = score(self.index, self.labels, [])
        self.assertEqual(r["fn"], 1)
        self.assertEqual(r["tn_annotated_sites_only"], 1)
        self.assertIsNone(r["precision_on_labeled_alerts"])
        self.assertEqual(r["recall_on_labeled_positive_sites"], 0)

    def test_wrong_hash_or_missing_file_rejected(self):
        for mutation in (lambda o: o["files"][0].update(sha256="wrong"), lambda o: o["files"].pop()):
            o = deepcopy(self.oracle)
            mutation(o)
            with self.assertRaises(ValueError):
                index_oracle(self.manifest, o)

    def test_overlapping_lines_rejected(self):
        self.oracle["files"][0]["locations"][1]["lines"] = [5, 8]
        with self.assertRaisesRegex(ValueError, "Overlapping"):
            index_oracle(self.manifest, self.oracle)

    def test_unreviewed_source_rejected(self):
        self.oracle["files"][1]["review_note"] = ""
        with self.assertRaises(ValueError):
            index_oracle(self.manifest, self.oracle)
