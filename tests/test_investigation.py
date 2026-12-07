import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.investigation import Target, investigate


class InvestigationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "A.java").write_text('class A {}\n')
        (self.root / "digest.properties").write_text('algorithm=MD5\n')
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.targets = [Target("sink", "source", "A.java", 1, 1),
                        Target("config", "configuration", "digest.properties", 1, 1)]

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def run_case(self, **kwargs):
        return investigate(self.root, self.commit, self.targets, **kwargs)

    def test_deterministic_real_git_evidence(self):
        result = self.run_case()
        self.assertEqual(result["status"], "evidence_ready")
        self.assertEqual(result["mode"], "deterministic")
        self.assertEqual(result["model_requests"], 0)
        self.assertTrue(result["review_required"])
        self.assertEqual(result["evidence"]["config"]["text"], "algorithm=MD5")
        self.assertEqual(len(result["events"]), 3)

    def test_adaptive_fixture_reads_tool_results(self):
        def choose(view):
            if "config" in view["available"]:
                return {"action":"lookup", "target":"config"}
            if view["evidence"]["config"]["text"] == "algorithm=MD5" and "sink" in view["available"]:
                return {"action":"lookup", "target":"sink"}
            return {"action":"finish", "citations":[c["id"] for c in view["evidence"].values()]}
        result = self.run_case(choose=choose)
        self.assertEqual(result["status"], "evidence_ready")
        self.assertEqual(result["mode"], "scripted_fixture")
        self.assertEqual(result["events"][0]["target"], "config")

    def test_out_of_scope_and_forged_references(self):
        for action, reason in [({"action":"lookup", "target":"secret"}, "target_not_available"),
                               ({"action":"lookup", "target":"sink", "path":"/etc/passwd"}, "invalid_action"),
                               ({"action":"finish", "citations":["fabricated"]}, "invalid_citations"),
                               ({"action":"finish", "citations":[]}, "incomplete_evidence"),
                               ({"action":"confirm"}, "invalid_action")]:
            with self.subTest(action=action):
                result = self.run_case(choose=lambda _: action)
                self.assertEqual((result["status"], result["reason"]), ("needs_review", reason))
                self.assertFalse(result["evidence"])

    def test_mutating_view_cannot_mutate_stored_citation(self):
        def choose(view):
            if view["available"]:
                return {"action":"lookup", "target":view["available"][0]}
            view["evidence"]["config"]["text"] = "forged"
            return {"action":"finish", "citations":[c["id"] for c in view["evidence"].values()]}
        result = self.run_case(choose=choose)
        self.assertEqual(result["status"], "evidence_ready")
        self.assertEqual(result["evidence"]["config"]["text"], "algorithm=MD5")

    def test_budget_and_missing_evidence(self):
        self.assertEqual(self.run_case(max_steps=1)["reason"], "step_budget_exhausted")
        self.targets[1] = Target("config", "configuration", "missing", 1, 1)
        result = self.run_case()
        self.assertEqual(result["reason"], "incomplete_evidence")
        self.assertEqual(result["missing_targets"], ["config"])
        self.assertEqual(result["events"][1]["status"], "unavailable")

    def test_independent_verification_is_mandatory(self):
        with patch("app.investigation.GitEvidence.verify", return_value=False):
            self.assertEqual(self.run_case()["reason"], "citation_verification_failed")

    def test_duplicate_target_and_step_validation(self):
        with self.assertRaises(ValueError):
            self.run_case(max_steps=99)
        self.targets.append(self.targets[0])
        with self.assertRaises(ValueError):
            self.run_case()
        self.targets[-1] = Target("other", "source", "A.java", 1, 1)
        with self.assertRaises(ValueError):
            self.run_case()

    def test_stop_and_failure_are_not_success(self):
        self.assertEqual(self.run_case(choose=lambda _: {"action":"stop"})["reason"], "review_requested")
        def fail(_):
            raise RuntimeError("fixture failure")
        self.assertEqual(self.run_case(choose=fail)["reason"], "chooser_failed")


if __name__ == "__main__":
    unittest.main()
