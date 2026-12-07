import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from app.review import compare
from app.verify_bundle import verify


class BundleTest(unittest.TestCase):
    def check(self, mutate):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = {"ruleId":"digest", "message":{"text":"audit"}}
            for side, results in (("base",[]), ("head",[result])):
                (root/f"{side}-pmd.sarif").write_text(json.dumps({"runs":[{"results":results}]}))
                (root/f"{side}-pmd.exitcode").write_text("0")
            coverage = {}
            status, rows = compare(root, ["pmd"], coverage)
            report = dict(tools=status, findings=rows, coverage=coverage)
            mutate(report, root)
            with zipfile.ZipFile(io.BytesIO(), "w") as z:
                for f in root.iterdir():
                    z.write(f, "evidence/"+f.name)
                return verify(z, report)

    def test_real_references_and_counterexamples(self):
        self.assertIn("verified", self.check(lambda r,p:None))
        for change in (lambda r,p:r["findings"].clear(),
                       lambda r,p:r["findings"][0].update(message="altered"),
                       lambda r,p:r["coverage"]["pmd"]["base"].update(results_read=8),
                       lambda r,p:(p/"head-pmd.exitcode").write_text("124"),
                       lambda r,p:(p/"head-pmd.sarif").unlink(),
                       lambda r,p:r.pop("coverage")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(change)
