import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from app.product_investigation_job import pair_binding,write_once,investigate

def report(repo="synthetic/operational-fixture",commit="a"*40):
    return {"repo":repo,"commit":commit,"tools":{},"findings":[],"coverage":{}}

def envelope(catalog="c"*64,snapshot="d"*64):
    return {"sha256":"e"*64,"receipt":{"catalog_sha256":catalog,"snapshot":snapshot}}

class ProductInvestigationJobTest(unittest.TestCase):
    def test_pair_requires_distinct_revisions(self):
        with self.assertRaises(ValueError):
            pair_binding(report(),envelope(),report(),envelope(),mode="offline_policy")

    def test_pair_requires_same_repository(self):
        with self.assertRaises(ValueError):
            pair_binding(report(),envelope(),report("other/repo","b"*40),envelope(),mode="offline_policy")

    def test_pair_requires_same_catalog(self):
        with self.assertRaises(ValueError):
            pair_binding(report(),envelope(),report(commit="b"*40),envelope(catalog="a"*64),mode="offline_policy")

    def test_private_hosted_pilot_rejected(self):
        with self.assertRaises(ValueError):
            pair_binding(report("private/repo"),envelope(),report("private/repo","b"*40),envelope(),mode="hosted")

    def test_offline_private_pair(self):
        result=pair_binding(report("private/repo"),envelope(),report("private/repo","b"*40),envelope(),mode="offline_policy")
        self.assertEqual(result["mode"],"offline_policy")
        self.assertNotEqual(result["report_binding"],result["comparison_report_binding"])

    def test_write_once_replay_and_tamper(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/"receipt.json"
            write_once(path,{"a":1})
            before=path.stat().st_mtime_ns
            write_once(path,{"a":1})
            self.assertEqual(path.stat().st_mtime_ns,before)
            with self.assertRaises(ValueError):
                write_once(path,{"a":2})

    def test_offline_rejects_chooser_before_admission(self):
        with patch("app.product_investigation_job.admit") as admit:
            with self.assertRaises(ValueError):
                investigate(None,None,None,None,chooser=lambda *_:None)
            admit.assert_not_called()
