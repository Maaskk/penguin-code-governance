import hashlib
import json
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from app.scanner_investigation import ScanBindingError, ScanScope, investigate_observation


class ScannerInvestigationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "src").mkdir()
        (self.root / "src/A.java").write_text('class A {\n  String value = "MD5";\n}\n')
        self.git("add", "src")
        self.git("commit", "-qm", "fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.artifact = self.root / "scan.sarif"
        self.doc = {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "fixture", "rules": [{"id": "weak-digest",
                "defaultConfiguration": {"level": "error"}}]}},
            "invocations": [{"executionSuccessful": True}],
            "results": [{"ruleId": "weak-digest", "message": {"text": "Review digest"},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/src/A.java"},
                                        "region": {"startLine": 2}}}]}]}]}
        self.write_artifact()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def write_artifact(self):
        raw = json.dumps(self.doc).encode()
        self.artifact.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        self.scope = ScanScope(self.commit, "fixture", digest, {"A.java": "src/A.java"})
        self.ref = digest + "#/runs/0/results/0"

    def run_case(self, **kwargs):
        return investigate_observation(self.root, kwargs.get("scope", self.scope), self.artifact,
                                       kwargs.get("ref", self.ref), kwargs.get("index", 0))

    def test_real_git_and_sarif_fixture(self):
        result = self.run_case()
        self.assertEqual(result["status"], "evidence_ready")
        self.assertTrue(result["review_required"])
        self.assertEqual(result["model_requests"], 0)
        self.assertEqual(result["observation"]["severity"], "error")
        self.assertEqual(result["observation"]["severity_source"], "rule_default")
        self.assertIn('"MD5"', result["evidence"]["scanner-location"]["text"])
        self.assertEqual(result["evidence"]["scanner-location"]["commit"], self.commit)

    def test_tampered_artifact_and_wrong_reference(self):
        with self.assertRaisesRegex(ScanBindingError, "identity"):
            self.run_case(ref=self.ref + "0")
        self.artifact.write_bytes(self.artifact.read_bytes() + b" ")
        with self.assertRaisesRegex(ScanBindingError, "digest mismatch"):
            self.run_case()

    def test_authorized_path_required(self):
        with self.assertRaisesRegex(ScanBindingError, "outside authorized scope"):
            self.run_case(scope=replace(self.scope, paths={}))
        self.doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "../private"
        self.write_artifact()
        with self.assertRaisesRegex(ScanBindingError, "outside authorized scope"):
            self.run_case()

    def test_invalid_location_and_incomplete_scan(self):
        for index in (True, -1, 2):
            with self.subTest(index=index), self.assertRaises(ScanBindingError):
                self.run_case(index=index)
        self.doc["runs"][0]["invocations"][0]["executionSuccessful"] = False
        self.write_artifact()
        with self.assertRaisesRegex(ScanBindingError, "Incomplete"):
            self.run_case()

    def test_worktree_edits_do_not_change_citation(self):
        (self.root / "src/A.java").write_text('class A {\n  String value = "SHA-256";\n}\n')
        result = self.run_case()
        self.assertIn('"MD5"', result["evidence"]["scanner-location"]["text"])

    def test_out_of_bounds_and_non_failure(self):
        result = self.doc["runs"][0]["results"][0]
        result["locations"][0]["physicalLocation"]["region"]["startLine"] = 200
        self.write_artifact()
        self.assertEqual(self.run_case()["status"], "needs_review")
        result["kind"] = "pass"
        self.write_artifact()
        with self.assertRaisesRegex(ScanBindingError, "not a located failure"):
            self.run_case()


if __name__ == "__main__":
    unittest.main()
