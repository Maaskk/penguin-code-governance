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
