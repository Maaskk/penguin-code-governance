import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.review import compare, read_scan
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
import store


class ScanReceiptsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "head-test.sarif"
        self.valid = {"ruleId": "rule", "message": {"text": "original"}}

    def test_partial_run_round_trips_through_storage(self):
        self.path.write_text(json.dumps({"runs": [{"results": [None, self.valid]}]}))
        self.path.with_suffix(".exitcode").write_text("124")
        (self.root/"base-test.sarif").write_text('{"runs":[{"results":[]}]}')
        coverage = {}
        tools, rows = compare(self.root, ["test"], coverage)
        self.assertEqual(tools, {"test": "incomplete"})
        rec = coverage["test"]["head"]
        self.assertEqual(rec["issues"], ["malformed_result", "scanner_exit"])
        self.assertEqual(rec["results_read"], 1)
        self.assertEqual(rows[0]["source_ref"], rec["sha256"] + "#/runs/0/results/1")
        report = dict(repo="sample", commit="abc", title="test", coverage=coverage, tools=tools, findings=rows)
        with patch.object(store, "DB", self.root/"db"):
            restored = store.read(store.publish(report))
            self.assertEqual(restored["coverage"], coverage)
            self.assertEqual(restored["reviews"][0]["evidence"], rows)
            for mutate in ("status", "ref"):
                altered = copy.deepcopy(report)
                if mutate == "status":
                    altered["tools"]["test"] = "complete"
                else:
                    altered["findings"][0]["source_ref"] = "0" * 64 + "#/runs/0/results/1"
                with self.assertRaises(ValueError):
                    store.publish(altered)

    def test_invalid_siblings_external_results_and_diagnostics(self):
        self.path.write_text(json.dumps({"runs":[[], {"externalPropertyFileReferences": {"results":[{}]},
            "invocations":[{"executionSuccessful":True, "toolConfigurationNotifications":[{"level":"error"}]}],
            "results":[self.valid]}]}))
        rows, receipt = read_scan(self.path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(receipt["issues"], ["external_properties_unresolved","malformed_run","scanner_diagnostic"])

    def test_broken_and_missing_artifacts_are_distinguishable(self):
        self.assertEqual(read_scan(self.path)[1]["issues"], ["missing_artifact"])
        self.path.write_bytes(b'{"runs":[')
        rows, receipt = read_scan(self.path)
        self.assertFalse(rows)
        self.assertEqual(receipt["issues"], ["invalid_json"])
        self.assertEqual(len(receipt["sha256"]), 64)

    def test_rule_default_priority_and_explicit_overrides(self):
        driver = {"rules":[{"id":"digest","defaultConfiguration":{"level":"error"}}]}
        results = [{"message":{"text":"by index"},"ruleIndex":0},
                   {"message":{"text":"by name"},"ruleId":"digest","level":"note"},
                   {"message":{"text":"ambiguous"},"ruleId":"other","ruleIndex":0}]
        self.path.write_text(json.dumps({"runs":[{"tool":{"driver":driver},"results":results}]}))
        rows, status = read_scan(self.path)
        self.assertEqual([(r["rule"],r["severity"]) for r in rows], [("digest","error"),("digest","note")])
        self.assertEqual(status["issues"],["malformed_result"])
