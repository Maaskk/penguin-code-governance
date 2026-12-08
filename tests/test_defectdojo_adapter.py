import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from app.defectdojo_adapter import build_plan,send_once,validate_endpoint


class DefectDojoAdapterTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"outbox.sqlite"
        names=[f"BenchmarkTest{i:05d}.java" for i in range(100)]
        self.raw=json.dumps({"errors":[],"paths":{"scanned":names},"results":[
            {"path":names[i%100],"check_id":"sqli-sink-control"} for i in range(130)]}).encode()
        mock=patch("app.defectdojo_adapter.ARTIFACT_SHA256",hashlib.sha256(self.raw).hexdigest())
        mock.start()
        self.addCleanup(mock.stop)
        self.plan=build_plan(self.raw,"import",123)
        self.calls=[]
    def send(self,*args):
        self.calls.append(args)
        return {"test_id":4,"engagement_id":123,"test_import_id":5}
    def test_safe_fields(self):
        f=self.plan["payload"]["fields"]
        self.assertEqual(f["verified"],"false")
        self.assertEqual(f["close_old_findings"],"false")
        self.assertEqual(f["auto_create_context"],"false")
        self.assertEqual(f["do_not_reactivate"],"true")
    def test_reimport_requires_explicit_test(self):
        with self.assertRaises(ValueError):
            build_plan(self.raw,"reimport",123)
        self.assertEqual(build_plan(self.raw,"reimport",123,4)["payload"]["fields"]["test"],"4")
    def test_acknowledged_once(self):
        r=send_once(self.db,"https://dojo.example.invalid","fixture",self.plan,self.raw,self.send)
        self.assertEqual(r["status"],"acknowledged_needs_reconciliation")
        r=send_once(self.db,"https://dojo.example.invalid","fixture",self.plan,self.raw,self.send)
        self.assertTrue(r["replayed"])
        self.assertEqual(len(self.calls),1)
    def test_timeout_blocks_retry(self):
        def fail(*args):
            self.calls.append(args)
            raise TimeoutError()
        r=send_once(self.db,"https://dojo.example.invalid","fixture",self.plan,self.raw,fail)
        self.assertEqual(r["status"],"uncertain_needs_reconciliation")
        r=send_once(self.db,"https://dojo.example.invalid","fixture",self.plan,self.raw,self.send)
        self.assertTrue(r["replayed"])
        self.assertEqual(len(self.calls),1)
    def test_mutated_artifact_and_scope(self):
        with self.assertRaises(ValueError):
            build_plan(self.raw+b" ","import",123)
        with self.assertRaises(ValueError):
            validate_endpoint("http://dojo.example.invalid")
        with self.assertRaises(ValueError):
            validate_endpoint("https://user:pass@dojo.example.invalid")
    def test_wrong_remote_engagement_uncertain(self):
        r=send_once(self.db,"https://dojo.example.invalid","fixture",self.plan,self.raw,
                    lambda *a:{"test_id":4,"engagement_id":999})
        self.assertEqual(r["status"],"uncertain_needs_reconciliation")
