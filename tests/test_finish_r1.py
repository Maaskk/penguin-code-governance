import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from benchmark.finish_r1 import check_checkpoint,available_images,BASE,PIN

class FinishR1Test(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.path=self.root/"summary.json"
        steps=[{"step":"test_fixture","status":"passed","tests_run":347,"skipped_tests":0,
                "exit_code":0,"log":"test_fixture.log"}]
        steps += [{"step":f"check_{i}","status":"passed"} for i in range(85)]
        steps += [{"step":n,"status":"not_requested"} for n in ("fresh_scanner","defectdojo_live","hosted_delegation","production_deployment")]
        self.data={"schema":"appsec.acceptance.v1","engine_commit":BASE,"benchmark_commit":PIN,
                   "status":"offline_checks_passed","python_tests_run":347,"python_tests_skipped":0,
                   "steps":steps,"counts":{"passed":86,"failed":0,"blocked":0,"not_requested":4}}
        (self.root/"test_fixture.log").write_text("Ran 347 tests in 1s\n\nOK\n")
        self.write()
    def write(self):
        self.path.write_text(json.dumps(self.data))
    def test_valid_checkpoint(self):
        self.assertEqual(check_checkpoint(self.path)["tests"],347)
    def test_reject_different_revision(self):
        self.data["engine_commit"]="a"*40
        self.write()
        with self.assertRaises(ValueError):
            check_checkpoint(self.path)
    def test_reject_missing_or_failed_log(self):
        (self.root/"test_fixture.log").write_text("Ran 347 tests in 1s\nFAILED\n")
        with self.assertRaises(ValueError):
            check_checkpoint(self.path)
    def test_reject_duplicate_step(self):
        self.data["steps"][1]["step"]="test_fixture"
        self.write()
        with self.assertRaises(ValueError):
            check_checkpoint(self.path)
    def test_discover_only_pinned_known_images(self):
        good="ghcr.io/gitleaks/gitleaks@sha256:"+"a"*64
        with patch("benchmark.finish_r1.subprocess.check_output",return_value=good+"\n"+good+"\nother/image@sha256:"+"b"*64+"\n"):
            self.assertEqual(available_images(),[good])
