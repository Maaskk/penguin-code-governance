import copy
import json
import tempfile
import unittest
from pathlib import Path
from app.gitleaks_scan import normalize
from app.pr_secret_scope import verify_side, summarize

PATH = "private-selected.txt"


def record(present, count):
    return {"secret_scope": [PATH], "selected": {},
            "omitted": {PATH: "explicit_secret_scope_excluded"} if present else {},
            "secret_present_count": int(present), "secret_observations": count,
            "secret_status": "selected_scope_scanned" if present else "selected_scope_absent",
            "artifacts": {"secret.sarif": "digest", "secret.exitcode": "digest"} if present else {}}


class PRSecretScopeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def artifact(self, path=PATH, count=1):
        rows = [{"File": path, "StartLine": 1, "EndLine": 1, "Secret": "SYNTHETIC"}] * count
        doc = normalize(rows, {path: {"lines": 1}}, 42 if count else 0)
        doc["runs"][0]["invocations"][0]["toolExecutionNotifications"] = [
            {"level": "warning", "message": {"text": "Selected tracked files only; repository-wide coverage not established."}}]
        (self.root / "secret.sarif").write_text(json.dumps(doc))
        (self.root / "secret.exitcode").write_text("0\n")

    def test_added_path_with_detection(self):
        self.artifact()
        before, after = record(False, 0), record(True, 1)
        verify_side(self.root, before)  # absence is represented by the verified manifest
        verify_side(self.root, after)
        result = summarize({"base": before, "head": after}, 1)
        self.assertEqual(result["added_selected_paths"], 1)
        self.assertEqual(result["base"]["execution"], "selected_scope_absent")
        self.assertEqual(result["head"]["reported_observations"], 1)
        self.assertNotIn(PATH, str(result))
        self.assertEqual(result["repository_coverage"], "not_established")

    def test_deleted_path_is_not_automatic_closure(self):
        result = summarize({"base": record(True, 1), "head": record(False, 0)}, 0)
        self.assertEqual(result["deleted_selected_paths"], 1)
        self.assertEqual(result["candidate_comparison"], "not_assessed")
        self.assertFalse(result["automatic_closure"])

    def test_zero_observations_is_scanned_not_clean(self):
        self.artifact(count=0)
        after = record(True, 0)
        verify_side(self.root, after)
        result = summarize({"base": after, "head": after}, 0)
        self.assertEqual(result["head"]["execution"], "selected_scope_scanned")
        self.assertEqual(result["common_selected_paths"], 1)
        self.assertTrue(result["review_required"])

    def test_absent_artifact_or_count_rejected(self):
        for bad in (dict(record(False, 0), artifacts={"secret.sarif": "x"}),
                    record(False, 1), dict(record(False, 0), secret_present_count=1)):
            with self.assertRaises(ValueError):
                verify_side(self.root, bad)

    def test_present_requires_evidence_and_exclusion(self):
        self.artifact()
        for bad in (dict(record(True, 1), artifacts={}),
                    dict(record(True, 1), omitted={}),
                    dict(record(True, 1), selected={PATH: "x"}),
                    record(True, 0)):
            with self.assertRaises(ValueError):
                verify_side(self.root, bad)

    def test_unselected_observation_and_failed_exit_rejected(self):
        self.artifact("another.txt")
        with self.assertRaises(ValueError):
            verify_side(self.root, record(True, 1))
        self.artifact()
        (self.root / "secret.exitcode").write_text("1\n")
        with self.assertRaises(ValueError):
            verify_side(self.root, record(True, 1))

    def test_scope_and_head_report_consistency(self):
        before, after = record(False, 0), record(True, 1)
        with self.assertRaises(ValueError):
            summarize({"base": before, "head": after}, 0)
        with self.assertRaises(ValueError):
            summarize({"base": before, "head": dict(after, secret_scope=["other.txt"])}, 1)
        with self.assertRaises(ValueError):
            summarize({"base": before, "head": before}, 0)
