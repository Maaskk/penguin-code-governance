import json
import tempfile
import unittest
from pathlib import Path
from app.review import compare

class ComparisonTest(unittest.TestCase):
    def test_missing_scanner_is_partial(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = {"runs": [{"results": []}]}
            for side in ("base", "head"):
                (root / f"{side}-semgrep.sarif").write_text(json.dumps(data))
            status, findings = compare(root, ["semgrep", "bandit"])
            self.assertEqual(status["semgrep"], "complete")
            self.assertEqual(status["bandit"], "incomplete")
            self.assertEqual(findings, [])

    def test_preserves_head_evidence_when_base_is_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = {"ruleId": "sample", "message": {"text": "Review digest"}}
            (root / "head-semgrep.sarif").write_text(json.dumps({"runs": [{"results": [result]}]}))
            status, findings = compare(root, ["semgrep"])
            self.assertEqual(status["semgrep"], "incomplete")
            self.assertEqual([(r["rule"], r["state"]) for r in findings], [("sample", "Baseline unavailable")])
