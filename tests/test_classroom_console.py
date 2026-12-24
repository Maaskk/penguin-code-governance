import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from benchmark.rc_guided_demo import export_demo, run


class ConsoleReview(unittest.TestCase):
    def test_fresh_report_export(self):
        def fake_container(command, stdout, **kwargs):
            self.assertIn("--network=none", command)
            is_pmd = "check" in command
            result = {"ruleId": "SystemPrintln" if is_pmd else "classroom-console",
                      "level": "warning" if is_pmd else "note", "message": {"text": "Output"},
                      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///src/Example.java" if is_pmd else "Example.java"},
                                                          "region": {"startLine": 1}}}]}
            stdout.write(json.dumps({"runs": [{"results": [result]}]}).encode())

        import benchmark.classroom_console as console
        with tempfile.TemporaryDirectory() as tmp, patch.object(console, "subprocess") as process:
            process.run.side_effect = fake_container
            root = Path(tmp)
            receipt = run(root, "console", "deferred")
            output = export_demo(root, root / "results", receipt)
            self.assertEqual(process.run.call_count, 2)
            self.assertEqual(receipt["new_scans"], 2)
            self.assertEqual(receipt["asvs"], [])
            self.assertEqual(receipt["human_events"], 1)
            self.assertEqual(receipt["priority"], "warning")
            self.assertEqual(len(receipt["artifacts"]), 2)
            for name in receipt["artifacts"]:
                result = json.loads((output / "Compare" / name).read_bytes())["runs"][0]["results"][0]
                self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "Example.java")
            for name, digest in receipt["artifacts"].items():
                self.assertEqual(hashlib.sha256((output / name).read_bytes()).hexdigest(), digest)
