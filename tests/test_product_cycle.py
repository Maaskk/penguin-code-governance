import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from benchmark.product_cycle import cycle,persist

CANDIDATE="a"*40


class ProductCycleTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.gate=Mock(return_value={"status":"verified","verified_tests":250,
                                    "verified_suites":45})
        self.review=Mock(return_value={"status":"verified_read_only","session_human_events":0,
            "reports":{"ordinary":{"workspace_scanner_cases":6,"current_decision_counts":{"pending":6}}},
            "selected_secret_execution":{"repository_coverage":"not_established"}})
        self.runtime=Mock(return_value={"status":"verified_unchanged_deployment_payload"})
        self.resources=Mock(return_value={"status":"planning_budget_met"})
        self.live=Mock(return_value={"status":"verified"})
        self.revision=Mock(return_value=CANDIDATE)

    def run_cycle(self,**kw):
        return cycle(self.root,CANDIDATE,(),(),gate_check=self.gate,review_check=self.review,
                     runtime_check=self.runtime,resource_check=self.resources,
                     live_check=self.live,revision_check=self.revision,**kw)

    def test_default_terminal_only(self):
        r=self.run_cycle()
        self.assertEqual(r["status"],"verified_offline")
        self.assertFalse(r["browser_required"])
        self.live.assert_not_called()
        self.assertEqual(json.loads((self.root/"receipt.json").read_text()),r)
        self.assertEqual(r["review"]["ordinary_cases"],6)

    def test_gate_failure_keeps_independent_checks_and_blocks_live(self):
        self.gate.return_value={"status":"incomplete","failed_suites":["test_one"]}
        r=self.run_cycle(dojo=("directory","project","job"))
        self.assertEqual(r["status"],"incomplete")
        self.review.assert_called_once()
        self.runtime.assert_called_once()
        self.resources.assert_called_once()
        self.live.assert_not_called()

    def test_insufficient_memory_does_not_invalidate_offline_evidence(self):
        self.resources.return_value={"status":"insufficient_planning_budget","docker_memory_bytes":7*1024**3}
        r=self.run_cycle(dojo=("directory","project","job"))
        self.assertTrue(r["offline_evidence_verified"])
        self.assertEqual(r["status"],"live_dojo_pending")
        self.live.assert_not_called()

    def test_explicit_live_stage_requires_all_checks(self):
        r=self.run_cycle(dojo=("directory","project","job"))
        self.assertEqual(r["status"],"verified_with_live_dojo")
        self.live.assert_called_once_with("directory","project","job")

    def test_exception_redaction_and_no_overwrite(self):
        self.review.side_effect=ValueError("PRIVATE TOKEN")
        r=self.run_cycle()
        self.assertNotIn("PRIVATE TOKEN",str(r))
        self.assertNotIn("PRIVATE TOKEN",(self.root/"review.json").read_text())
        self.assertEqual(r["status"],"incomplete")
        with self.assertRaises(FileExistsError):
            persist(self.root,"review",{})

    def test_revision_change_blocks_live(self):
        self.revision.return_value="b"*40
        r=self.run_cycle(dojo=("directory","project","job"))
        self.assertFalse(r["offline_evidence_verified"])
        self.live.assert_not_called()
